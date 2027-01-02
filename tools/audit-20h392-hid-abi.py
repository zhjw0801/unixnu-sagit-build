#!/usr/bin/env python3
"""Audit stock 20H392 kernelcache HID metadata without qualifying native ABI.

This tool is deliberately an evidence extractor.  It verifies the complete
kernelcache hash, parses the ARM64 Mach-O ``__PRELINK_INFO.__info`` section,
resolves OSUnserializeXML ``ID``/``IDREF`` values, and reports the three stock
HID-related kext records, simple IOHID string counts, and display-only
embedded IOHIDFamily section, RTTI-marker, class-string, and executable-pointer
run evidence.  The output records audit evidence only.  It never edits the
input and never claims that the private ``IOHIDDevice`` ABI is qualified for
the MI6 image.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import struct
import sys
import xml.etree.ElementTree as ET


MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 0x2
MH_KEXT_BUNDLE = 0xB
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UUID = 0x1B
MACH_HEADER_64_SIZE = 32
SEGMENT_COMMAND_64_SIZE = 72
SECTION_64_SIZE = 80
PRINTABLE_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
VM_PROT_EXECUTE = 0x4
ZEROFILL_SECTION_TYPES = frozenset((0x1, 0xC, 0x12))
RTTI_MARKERS = ("_ZTI", "_ZTV", "_ZTS", "typeinfo", "vtable")
EXECUTABLE_POINTER_RUN_PREVIEW = 8

# Exact NUL-delimited class strings in the 20H392 IOHIDFamily __cstring
# section.  Keep this list explicit so substring matches such as
# "site.IOHIDDevice" or "IOHIDDeviceForceInterfaceRematch" are not counted.
EXACT_CLASS_STRINGS = (
    "AppleEmbeddedHIDEventService",
    "AppleEmbeddedKeyboard",
    "AppleUserHIDDevice",
    "AppleUserHIDEventService",
    "DigitizerTransducer",
    "EventElementCollection",
    "IOHIDAsyncReportQueue",
    "IOHIDClientData",
    "IOHIDDevice",
    "IOHIDDeviceElementContainer",
    "IOHIDDeviceShim",
    "IOHIDElement",
    "IOHIDElementContainer",
    "IOHIDElementPrivate",
    "IOHIDEvent",
    "IOHIDEventDriver",
    "IOHIDEventDummyService",
    "IOHIDEventQueue",
    "IOHIDEventService",
    "IOHIDEventServiceFastPathUserClient",
    "IOHIDEventServiceQueue",
    "IOHIDEventServiceUserClient",
    "IOHIDEventSource",
    "IOHIDInterface",
    "IOHIDKeyboardEventDevice",
    "IOHIDLibUserClient",
    "IOHIDOOBReportDescriptor",
    "IOHIDPointingEventDevice",
    "IOHIDProviderPropertyMerger",
    "IOHIDReportElementQueue",
    "IOHIDResource",
    "IOHIDResourceDeviceUserClient",
    "IOHIDResourceQueue",
    "IOHIDUserDevice",
    "OSAction_IOHIDDevice__CompleteReport",
    "OSAction_IOHIDEventService__CopyEvent",
    "OSAction_IOHIDEventService__SetLED",
    "OSAction_IOHIDEventService__SetUserProperties",
    "TransducerState",
)

TARGET_BUNDLES = (
    "com.apple.iokit.IOHIDFamily",
    "com.apple.driver.AppleMultitouchSPI",
    "com.apple.driver.AppleMultitouchDriver",
)

# SHA-256 of the decompressed arm64 20H392 stock kernelcache used by the
# local live audit. Only this pin is reported as stock metadata evidence.
PINNED_STOCK_20H392_SHA256 = (
    "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
)


class AuditError(Exception):
    """Raised when the supplied kernelcache cannot provide the requested evidence."""


class EvidenceUnavailable(AuditError):
    """Raised when an optional embedded image is absent from the input."""


def _read_kernelcache(path: pathlib.Path) -> tuple[bytes, str]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise AuditError(f"cannot read kernelcache {path}: {exc}") from exc
    return data, hashlib.sha256(data).hexdigest()


def _prelink_info_section(data: bytes) -> bytes:
    if len(data) < MACH_HEADER_64_SIZE:
        raise AuditError("kernelcache is shorter than a 64-bit Mach-O header")
    try:
        magic, cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
            "<8I", data, 0
        )
    except struct.error as exc:
        raise AuditError("cannot unpack the Mach-O header") from exc
    if magic != MAGIC_64:
        raise AuditError(f"unexpected Mach-O magic 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64:
        raise AuditError(f"unexpected Mach-O CPU type 0x{cputype:08x}")
    commands_end = MACH_HEADER_64_SIZE + sizeofcmds
    if commands_end > len(data):
        raise AuditError("Mach-O load commands extend beyond the file")

    command_offset = MACH_HEADER_64_SIZE
    found: tuple[int, int] | None = None
    for _ in range(ncmds):
        if command_offset + 8 > commands_end:
            raise AuditError("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, command_offset)
        if cmdsize < 8 or command_offset + cmdsize > commands_end:
            raise AuditError("invalid Mach-O load command size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < SEGMENT_COMMAND_64_SIZE:
                raise AuditError("truncated LC_SEGMENT_64 command")
            segment_name = data[command_offset + 8:command_offset + 24].split(b"\0", 1)[0]
            nsects = struct.unpack_from("<I", data, command_offset + 64)[0]
            sections_end = command_offset + SEGMENT_COMMAND_64_SIZE + nsects * SECTION_64_SIZE
            if sections_end > command_offset + cmdsize:
                raise AuditError("LC_SEGMENT_64 section table exceeds command size")
            section_offset = command_offset + SEGMENT_COMMAND_64_SIZE
            for _section_index in range(nsects):
                section = data[section_offset:section_offset + SECTION_64_SIZE]
                sectname = section[:16].split(b"\0", 1)[0]
                section_segment = section[16:32].split(b"\0", 1)[0]
                section_size = struct.unpack_from("<Q", section, 40)[0]
                file_offset = struct.unpack_from("<I", section, 48)[0]
                if segment_name == b"__PRELINK_INFO" and section_segment == b"__PRELINK_INFO" and sectname == b"__info":
                    found = (file_offset, section_size)
                    break
                section_offset += SECTION_64_SIZE
            if found is not None:
                break
        command_offset += cmdsize

    if found is None:
        raise AuditError("missing __PRELINK_INFO.__info section")
    file_offset, section_size = found
    end = file_offset + section_size
    if file_offset > len(data) or end > len(data):
        raise AuditError("__PRELINK_INFO.__info extends beyond the file")
    section = data[file_offset:end].split(b"\0", 1)[0]
    if not section:
        raise AuditError("__PRELINK_INFO.__info is empty")
    return section


def _parse_macho_segments(
    data: bytes,
    base_offset: int,
    *,
    label: str,
    allowed_filetypes: tuple[int, ...],
) -> tuple[list[dict[str, object]], tuple[int, int, int, int] | None]:
    """Parse file-backed segments and LC_SYMTAB from a 64-bit ARM64 Mach-O."""
    if base_offset < 0 or base_offset + MACH_HEADER_64_SIZE > len(data):
        raise AuditError(f"{label} is shorter than a 64-bit Mach-O header")
    try:
        magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
            "<8I", data, base_offset
        )
    except struct.error as exc:
        raise AuditError(f"cannot unpack the {label} Mach-O header") from exc
    if magic != MAGIC_64:
        raise AuditError(f"unexpected {label} Mach-O magic 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64:
        raise AuditError(f"unexpected {label} Mach-O CPU type 0x{cputype:08x}")
    if filetype not in allowed_filetypes:
        raise AuditError(f"unexpected {label} Mach-O file type 0x{filetype:x}")

    commands_end = base_offset + MACH_HEADER_64_SIZE + sizeofcmds
    if commands_end > len(data):
        raise AuditError(f"{label} Mach-O load commands extend beyond the file")

    command_offset = base_offset + MACH_HEADER_64_SIZE
    segments: list[dict[str, object]] = []
    symtab: tuple[int, int, int, int] | None = None
    for _ in range(ncmds):
        if command_offset + 8 > commands_end:
            raise AuditError(f"truncated {label} Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, command_offset)
        if cmdsize < 8 or command_offset + cmdsize > commands_end:
            raise AuditError(f"invalid {label} Mach-O load command size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < SEGMENT_COMMAND_64_SIZE:
                raise AuditError(f"truncated {label} LC_SEGMENT_64 command")
            segment_name = data[command_offset + 8:command_offset + 24].split(b"\0", 1)[0]
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _segflags = struct.unpack_from(
                "<4Q4I", data, command_offset + 24
            )
            sections_end = command_offset + SEGMENT_COMMAND_64_SIZE + nsects * SECTION_64_SIZE
            if sections_end > command_offset + cmdsize:
                raise AuditError(f"{label} LC_SEGMENT_64 section table exceeds command size")
            sections: list[dict[str, object]] = []
            section_offset = command_offset + SEGMENT_COMMAND_64_SIZE
            for _section_index in range(nsects):
                section = data[section_offset:section_offset + SECTION_64_SIZE]
                sectname = section[:16].split(b"\0", 1)[0]
                section_segment = section[16:32].split(b"\0", 1)[0]
                section_vmaddr, section_size = struct.unpack_from("<QQ", section, 32)
                section_fileoff, _align, _reloff, _nreloc, section_flags = struct.unpack_from(
                    "<5I", section, 48
                )
                sections.append(
                    {
                        "name": sectname.decode("ascii", "replace"),
                        "segment": (
                            section_segment or segment_name
                        ).decode("ascii", "replace"),
                        "vmaddr": section_vmaddr,
                        "size": section_size,
                        "fileoff": section_fileoff,
                        "reloff": _reloff,
                        "nreloc": _nreloc,
                        "flags": section_flags,
                    }
                )
                section_offset += SECTION_64_SIZE
            segments.append(
                {
                    "name": segment_name.decode("ascii", "replace"),
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "sections": sections,
                }
            )
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise AuditError(f"truncated {label} LC_SYMTAB command")
            if symtab is not None:
                raise AuditError(f"multiple {label} LC_SYMTAB commands")
            symtab = struct.unpack_from("<4I", data, command_offset + 8)
        command_offset += cmdsize
    return segments, symtab


def _file_offset_for_va(
    segments: list[dict[str, object]],
    va: int,
    length: int,
    *,
    label: str,
) -> int:
    """Resolve a VA extent to a file offset relative to the Mach-O image base."""
    if length < 0:
        raise AuditError(f"{label} extent length is negative")
    matches: list[int] = []
    for segment in segments:
        seg_va = int(segment["vmaddr"])
        seg_filesize = int(segment["filesize"])
        if seg_filesize == 0:
            continue
        if seg_va <= va and va + length <= seg_va + seg_filesize:
            matches.append(int(segment["fileoff"]) + (va - seg_va))
    if len(matches) != 1:
        raise AuditError(
            f"{label} VA 0x{va:x}+0x{length:x} maps to {len(matches)} file-backed segments"
        )
    return matches[0]


def _unique_segment(
    segments: list[dict[str, object]], name: str, *, label: str
) -> dict[str, object]:
    matches = [segment for segment in segments if segment["name"] == name]
    if len(matches) != 1:
        raise AuditError(f"{label} has {len(matches)} {name} segments; expected 1")
    return matches[0]


def _embedded_file_backed_sections(
    data: bytes,
    top_segments: list[dict[str, object]],
    embedded_segments: list[dict[str, object]],
    *,
    label: str,
) -> list[dict[str, object]]:
    """Resolve embedded sections through top-level kernelcache VM mappings."""
    resolved: list[dict[str, object]] = []
    for segment in embedded_segments:
        segment_name = str(segment["name"])
        segment_vmaddr = int(segment["vmaddr"])
        segment_vmsize = int(segment["vmsize"])
        segment_fileoff = int(segment["fileoff"])
        segment_filesize = int(segment["filesize"])
        if segment_filesize <= 0:
            continue
        for section in segment.get("sections", []):
            section_name = str(section["name"])
            section_size = int(section["size"])
            section_type = int(section["flags"]) & 0xFF
            section_fileoff = int(section["fileoff"])
            section_vmaddr = int(section["vmaddr"])
            if section_size <= 0 or section_type in ZEROFILL_SECTION_TYPES:
                continue
            if not (
                segment_fileoff <= section_fileoff
                and section_fileoff + section_size <= segment_fileoff + segment_filesize
            ):
                continue
            if not (
                segment_vmaddr <= section_vmaddr
                and section_vmaddr + section_size <= segment_vmaddr + segment_vmsize
            ):
                raise AuditError(
                    f"{label} section {segment_name}.{section_name} lies outside its segment"
                )

            full_name = f"{segment_name}.{section_name}"
            # The prelinked embedded segment file offsets are not a contiguous
            # image offset.  Resolve every section from its VM extent through
            # the top-level kernelcache segment table instead.
            file_offset = _file_offset_for_va(
                top_segments,
                section_vmaddr,
                section_size,
                label=f"{label} {full_name}",
            )
            if file_offset < 0 or file_offset + section_size > len(data):
                raise AuditError(
                    f"{label} section {full_name} extends beyond the kernelcache"
                )
            section_bytes = data[file_offset:file_offset + section_size]
            resolved.append(
                {
                    "file_offset": file_offset,
                    "name": full_name,
                    "section": section_name,
                    "segment": segment_name,
                    "sha256": hashlib.sha256(section_bytes).hexdigest(),
                    "size": section_size,
                    "vm_address": f"0x{section_vmaddr:x}",
                }
            )
    resolved.sort(
        key=lambda item: (
            int(str(item["vm_address"]), 0),
            int(item["file_offset"]),
            str(item["name"]),
        )
    )
    return resolved


def _exact_class_strings(
    data: bytes, sections: list[dict[str, object]]
) -> list[dict[str, object]]:
    """Find exact NUL-delimited class strings in __TEXT.__cstring."""
    cstring_sections = [
        section for section in sections if section["name"] == "__TEXT.__cstring"
    ]
    if not cstring_sections:
        return []
    if len(cstring_sections) != 1:
        raise AuditError(
            f"IOHIDFamily has {len(cstring_sections)} __TEXT.__cstring sections; expected 1"
        )
    section = cstring_sections[0]
    file_offset = int(section["file_offset"])
    size = int(section["size"])
    section_vmaddr = int(str(section["vm_address"]), 0)
    blob = data[file_offset:file_offset + size]
    found: list[dict[str, object]] = []
    for name in EXACT_CLASS_STRINGS:
        needle = name.encode("ascii") + b"\0"
        search_offset = 0
        while True:
            position = blob.find(needle, search_offset)
            if position < 0:
                break
            if position == 0 or blob[position - 1] == 0:
                found.append(
                    {
                        "file_offset": file_offset + position,
                        "name": name,
                        "pointer_xref_count": 0,
                        "section": "__TEXT.__cstring",
                        "vm_address": f"0x{section_vmaddr + position:x}",
                    }
                )
            search_offset = position + 1
    found.sort(
        key=lambda item: (
            int(str(item["vm_address"]), 0),
            str(item["name"]),
        )
    )
    return found


def _executable_vm_ranges(
    top_segments: list[dict[str, object]],
    embedded_segments: list[dict[str, object]],
) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for segment in (*top_segments, *embedded_segments):
        filesize = int(segment["filesize"])
        if filesize <= 0 or (int(segment["initprot"]) & VM_PROT_EXECUTE) == 0:
            continue
        start = int(segment["vmaddr"])
        ranges.append((start, start + filesize))
    ranges.sort()
    merged: list[tuple[int, int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _is_executable_pointer(
    value: int, executable_ranges: list[tuple[int, int]]
) -> bool:
    for start, end in executable_ranges:
        if value < start:
            return False
        if value < end:
            return True
    return False


def _scan_pointer_evidence(
    data: bytes,
    sections: list[dict[str, object]],
    class_strings: list[dict[str, object]],
    executable_ranges: list[tuple[int, int]],
) -> tuple[dict[str, int], dict[str, object]]:
    """Count class-string pointers and executable-pointer runs in sections."""
    address_to_names: dict[int, list[str]] = {}
    for item in class_strings:
        address = int(str(item["vm_address"]), 0)
        address_to_names.setdefault(address, []).append(str(item["name"]))
    address_counts = {address: 0 for address in address_to_names}
    name_counts: dict[str, int] = {}
    for item in class_strings:
        name_counts[str(item["name"])] = 0

    runs: list[dict[str, object]] = []
    for section in sections:
        section_vmaddr = int(str(section["vm_address"]), 0)
        section_fileoff = int(section["file_offset"])
        section_size = int(section["size"])
        blob = data[section_fileoff:section_fileoff + section_size]
        first_offset = (-section_vmaddr) & 7
        word_count = max(0, (section_size - first_offset) // 8)
        run_start_word: int | None = None
        for word_index in range(word_count):
            relative_offset = first_offset + word_index * 8
            value = struct.unpack_from("<Q", blob, relative_offset)[0]
            if value in address_counts:
                address_counts[value] += 1
                for name in address_to_names[value]:
                    name_counts[name] += 1
            if _is_executable_pointer(value, executable_ranges):
                if run_start_word is None:
                    run_start_word = word_index
            elif run_start_word is not None:
                start_offset = first_offset + run_start_word * 8
                runs.append(
                    {
                        "file_offset": section_fileoff + start_offset,
                        "length": word_index - run_start_word,
                        "section": str(section["name"]),
                        "vm_address": f"0x{section_vmaddr + start_offset:x}",
                    }
                )
                run_start_word = None
        if run_start_word is not None:
            start_offset = first_offset + run_start_word * 8
            runs.append(
                {
                    "file_offset": section_fileoff + start_offset,
                    "length": word_count - run_start_word,
                    "section": str(section["name"]),
                    "vm_address": f"0x{section_vmaddr + start_offset:x}",
                }
            )

    for item in class_strings:
        address = int(str(item["vm_address"]), 0)
        item["pointer_xref_count"] = address_counts.get(address, 0)

    runs.sort(
        key=lambda item: (
            int(str(item["vm_address"]), 0),
            int(item["file_offset"]),
            str(item["section"]),
        )
    )
    max_length = max((int(run["length"]) for run in runs), default=0)
    preview = runs[:EXECUTABLE_POINTER_RUN_PREVIEW]
    pointer_runs = {
        "max_length": max_length,
        "run_count": len(runs),
        "runs": preview,
        "runs_truncated": len(runs) > len(preview),
    }
    return {name: name_counts[name] for name in sorted(name_counts)}, pointer_runs


def _embedded_raw_file_ranges(
    data: bytes,
    top_segments: list[dict[str, object]],
    embedded_segments: list[dict[str, object]],
    *,
    label: str,
) -> list[tuple[int, int]]:
    """Return merged top-level file ranges for embedded file-backed segments."""
    ranges: list[tuple[int, int]] = []
    for segment in embedded_segments:
        filesize = int(segment["filesize"])
        if filesize <= 0:
            continue
        vmaddr = int(segment["vmaddr"])
        segment_name = str(segment["name"])
        file_offset = _file_offset_for_va(
            top_segments,
            vmaddr,
            filesize,
            label=f"{label} {segment_name}",
        )
        if file_offset < 0 or file_offset + filesize > len(data):
            raise AuditError(
                f"{label} segment {segment_name} extends beyond the kernelcache"
            )
        ranges.append((file_offset, file_offset + filesize))
    ranges.sort()
    merged: list[tuple[int, int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _rtti_marker_counts(
    data: bytes,
    top_segments: list[dict[str, object]],
    embedded_segments: list[dict[str, object]],
    *,
    label: str,
) -> dict[str, int]:
    counts = {marker: 0 for marker in RTTI_MARKERS}
    ranges = _embedded_raw_file_ranges(
        data, top_segments, embedded_segments, label=label
    )
    for start, end in ranges:
        blob = data[start:end]
        for marker in RTTI_MARKERS:
            counts[marker] += blob.count(marker.encode("ascii"))
    return counts


def _binary_internal_evidence(
    data: bytes,
    top_segments: list[dict[str, object]],
    embedded_segments: list[dict[str, object]],
    *,
    label: str,
) -> dict[str, object]:
    sections = _embedded_file_backed_sections(
        data, top_segments, embedded_segments, label=label
    )
    class_strings = _exact_class_strings(data, sections)
    executable_ranges = _executable_vm_ranges(top_segments, embedded_segments)
    class_xref_counts, pointer_runs = _scan_pointer_evidence(
        data, sections, class_strings, executable_ranges
    )
    return {
        "class_string_pointer_xref_counts": class_xref_counts,
        "class_strings": class_strings,
        "executable_pointer_runs": pointer_runs,
        "file_backed_sections": sections,
        "reason": None,
        "rtti_marker_counts": _rtti_marker_counts(
            data, top_segments, embedded_segments, label=label
        ),
        "status": "available",
        "used_for_abi_qualification": False,
    }


def _unavailable_binary_internal(reason: str) -> dict[str, object]:
    return {
        "class_string_pointer_xref_counts": {},
        "class_strings": [],
        "executable_pointer_runs": {
            "max_length": 0,
            "run_count": 0,
            "runs": [],
            "runs_truncated": False,
        },
        "file_backed_sections": [],
        "reason": reason,
        "rtti_marker_counts": {marker: None for marker in RTTI_MARKERS},
        "status": "unavailable",
        "used_for_abi_qualification": False,
    }


def _embedded_symtab_symbol_count(
    data: bytes,
    base_offset: int,
    symtab: tuple[int, int, int, int] | None,
    *,
    label: str,
) -> int | None:
    if symtab is None:
        return None
    symoff, nsyms, stroff, strsize = symtab
    if nsyms == 0:
        return 0
    sym_fileoff = base_offset + symoff
    str_fileoff = base_offset + stroff
    if (
        sym_fileoff < 0
        or str_fileoff < 0
        or sym_fileoff + nsyms * 16 > len(data)
        or str_fileoff + strsize > len(data)
    ):
        raise AuditError(f"{label} LC_SYMTAB tables exceed file size")
    return nsyms


def _macho_uuid(data: bytes, base_offset: int, *, label: str) -> str | None:
    """Return a Mach-O UUID as lowercase hex, or None when LC_UUID is absent."""
    if base_offset < 0 or base_offset + MACH_HEADER_64_SIZE > len(data):
        raise AuditError(f"{label} is shorter than a 64-bit Mach-O header")
    try:
        magic, cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
            "<8I", data, base_offset
        )
    except struct.error as exc:
        raise AuditError(f"cannot unpack the {label} Mach-O header") from exc
    if magic != MAGIC_64:
        raise AuditError(f"unexpected {label} Mach-O magic 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64:
        raise AuditError(f"unexpected {label} Mach-O CPU type 0x{cputype:08x}")
    commands_end = base_offset + MACH_HEADER_64_SIZE + sizeofcmds
    if commands_end > len(data):
        raise AuditError(f"{label} Mach-O load commands extend beyond the file")

    command_offset = base_offset + MACH_HEADER_64_SIZE
    image_uuid: str | None = None
    for _ in range(ncmds):
        if command_offset + 8 > commands_end:
            raise AuditError(f"truncated {label} Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, command_offset)
        if cmdsize < 8 or command_offset + cmdsize > commands_end:
            raise AuditError(f"invalid {label} Mach-O load command size")
        if cmd == LC_UUID:
            if cmdsize != 24:
                raise AuditError(f"invalid {label} LC_UUID command size {cmdsize}")
            if image_uuid is not None:
                raise AuditError(f"multiple {label} LC_UUID commands")
            image_uuid = data[command_offset + 8:command_offset + 24].hex()
        command_offset += cmdsize
    return image_uuid


def _unavailable_text_exec_identity(reason: str) -> dict[str, object]:
    return {
        "bundle_identifier": TARGET_BUNDLES[0],
        "file_offset": None,
        "reason": reason,
        "segment": "__TEXT_EXEC",
        "sha256": None,
        "size": None,
        "status": "unavailable",
        "vm_address": None,
    }


def _iohid_family_internal_evidence(
    data: bytes, iohid_record: dict[str, object]
) -> tuple[dict[str, object], int | None, str | None, dict[str, object]]:
    """Resolve the embedded IOHIDFamily image and extract display-only evidence."""
    try:
        load_address = int(str(iohid_record["load_address"]), 0)
        executable_size = int(iohid_record["size"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AuditError("invalid IOHIDFamily prelink extent") from exc
    if executable_size <= 0:
        raise AuditError("IOHIDFamily prelink executable size is not positive")

    top_segments, _ = _parse_macho_segments(
        data, 0, label="kernelcache", allowed_filetypes=(MH_EXECUTE,)
    )
    try:
        header_offset = _file_offset_for_va(
            top_segments, load_address, MACH_HEADER_64_SIZE, label="IOHIDFamily kernelcache"
        )
    except AuditError as exc:
        if "maps to 0 file-backed segments" not in str(exc):
            raise
        raise EvidenceUnavailable(
            f"IOHIDFamily Mach-O image is not present in the kernelcache: {exc}"
        ) from exc
    if header_offset < 0 or header_offset + MACH_HEADER_64_SIZE > len(data):
        raise AuditError("IOHIDFamily Mach-O header is outside the kernelcache")

    embedded_segments, symtab = _parse_macho_segments(
        data,
        header_offset,
        label="IOHIDFamily",
        allowed_filetypes=(MH_KEXT_BUNDLE, MH_EXECUTE),
    )
    image_uuid = _macho_uuid(data, header_offset, label="IOHIDFamily")
    text_segment = _unique_segment(embedded_segments, "__TEXT", label="IOHIDFamily")
    if int(text_segment["vmaddr"]) != load_address:
        raise AuditError(
            f"IOHIDFamily __TEXT vmaddr 0x{int(text_segment['vmaddr']):x} "
            f"does not match prelink load address 0x{load_address:x}"
        )
    if int(text_segment["filesize"]) != executable_size:
        raise AuditError(
            f"IOHIDFamily __TEXT filesize 0x{int(text_segment['filesize']):x} "
            f"does not match prelink executable size 0x{executable_size:x}"
        )

    text_exec_segment = _unique_segment(embedded_segments, "__TEXT_EXEC", label="IOHIDFamily")
    text_exec_va = int(text_exec_segment["vmaddr"])
    text_exec_size = int(text_exec_segment["filesize"])
    if text_exec_size <= 0:
        raise AuditError("IOHIDFamily __TEXT_EXEC segment is empty")
    if (int(text_exec_segment["initprot"]) & VM_PROT_EXECUTE) == 0:
        raise AuditError("IOHIDFamily __TEXT_EXEC segment is not executable")

    embedded_offset = _file_offset_for_va(
        embedded_segments, text_exec_va, text_exec_size, label="IOHIDFamily"
    )
    text_exec_offset = header_offset + embedded_offset
    top_level_offset = _file_offset_for_va(
        top_segments, text_exec_va, text_exec_size, label="IOHIDFamily kernelcache"
    )
    if text_exec_offset != top_level_offset:
        raise AuditError(
            f"IOHIDFamily __TEXT_EXEC file offset 0x{text_exec_offset:x} "
            f"does not match kernelcache mapping 0x{top_level_offset:x}"
        )
    if text_exec_offset < 0 or text_exec_offset + text_exec_size > len(data):
        raise AuditError("IOHIDFamily __TEXT_EXEC extends beyond the kernelcache")

    digest = hashlib.sha256(
        data[text_exec_offset:text_exec_offset + text_exec_size]
    ).hexdigest()
    symtab_symbol_count = _embedded_symtab_symbol_count(
        data, header_offset, symtab, label="IOHIDFamily"
    )
    identity = {
        "bundle_identifier": TARGET_BUNDLES[0],
        "file_offset": text_exec_offset,
        "reason": None,
        "segment": "__TEXT_EXEC",
        "sha256": digest,
        "size": text_exec_size,
        "status": "available",
        "vm_address": f"0x{text_exec_va:x}",
    }
    binary_internal = _binary_internal_evidence(
        data, top_segments, embedded_segments, label="IOHIDFamily"
    )
    return identity, symtab_symbol_count, image_uuid, binary_internal


def _iohid_family_text_exec_identity(
    data: bytes, iohid_record: dict[str, object]
) -> tuple[dict[str, object], int | None, str | None]:
    """Compatibility wrapper returning the __TEXT_EXEC identity and UUID fields."""
    identity, symtab_symbol_count, image_uuid, _ = _iohid_family_internal_evidence(
        data, iohid_record
    )
    return identity, symtab_symbol_count, image_uuid


def _abi_contract(
    actual_sha256: str,
    stock_pin_match: bool,
    kernelcache_uuid: str | None,
    text_exec_identity: dict[str, object],
    symtab_symbol_count: int | None,
    iohid_family_uuid: str | None,
) -> dict[str, object]:
    if text_exec_identity["status"] != "available":
        layout_reason = (
            "IOHIDDevice instance size and vtable layout unavailable because "
            f"{text_exec_identity['reason']}"
        )
    elif symtab_symbol_count is None:
        layout_reason = (
            "IOHIDDevice instance size and vtable layout unavailable: embedded "
            "IOHIDFamily Mach-O has no LC_SYMTAB, so the IOHIDDevice metaclass "
            "and vtable cannot be resolved safely"
        )
    elif symtab_symbol_count == 0:
        layout_reason = (
            "IOHIDDevice instance size and vtable layout unavailable: embedded "
            "IOHIDFamily Mach-O LC_SYMTAB is stripped (0 symbols), so the "
            "IOHIDDevice metaclass and vtable cannot be resolved safely"
        )
    else:
        layout_reason = (
            "IOHIDDevice instance size and vtable layout unavailable: this "
            "metadata-only audit does not qualify the IOHIDDevice metaclass/vtable "
            f"from {symtab_symbol_count} embedded symbols"
        )
    return {
        "abi_qualification": "UNQUALIFIED",
        "bundle_identifier": TARGET_BUNDLES[0],
        "class_name": "IOHIDDevice",
        "contract_complete": False,
        "blockers": [
            "IOHIDDevice instance size is unverified",
            "IOHIDDevice vtable layout is unverified",
            "IOHIDDevice method signatures are unverified",
        ],
        "evidence": {
            "iohid_family_text_exec_sha256": text_exec_identity["sha256"],
            "iohid_family_text_exec_status": text_exec_identity["status"],
            "iohid_family_uuid": iohid_family_uuid,
            "kernelcache_sha256": actual_sha256,
            "kernelcache_uuid": kernelcache_uuid,
            "stock_kernelcache_pin_matched": stock_pin_match,
            "symtab_symbol_count": symtab_symbol_count,
        },
        "iohid_device": {
            "instance_size": None,
            "reason": layout_reason,
            "status": "unavailable",
            "vtable_layout": None,
        },
    }


def _xml_value(element: ET.Element, ids: dict[str, ET.Element], active: frozenset[str] = frozenset()):
    ref = element.attrib.get("IDREF")
    if ref is not None:
        if ref in active:
            raise AuditError(f"cyclic OSUnserializeXML IDREF {ref}")
        target = ids.get(ref)
        if target is None:
            raise AuditError(f"unresolved OSUnserializeXML IDREF {ref}")
        return _xml_value(target, ids, active | {ref})
    if element.tag == "string" or element.tag == "integer":
        return element.text or ""
    if element.tag == "true":
        return True
    if element.tag == "false":
        return False
    if element.tag == "data":
        return element.text or ""
    return None


def _parse_prelink_xml(section: bytes) -> tuple[ET.Element, dict[str, ET.Element]]:
    try:
        root = ET.fromstring(section)
    except (ET.ParseError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot parse __PRELINK_INFO.__info XML: {exc}") from exc
    ids: dict[str, ET.Element] = {}
    for element in root.iter():
        identifier = element.attrib.get("ID")
        if identifier is not None:
            if identifier in ids:
                raise AuditError(f"duplicate OSUnserializeXML ID {identifier}")
            ids[identifier] = element
    return root, ids


def _dict_values(element: ET.Element, ids: dict[str, ET.Element]) -> dict[str, object]:
    children = list(element)
    if len(children) % 2:
        raise AuditError("odd number of children in OSUnserializeXML dict")
    values: dict[str, object] = {}
    for key_element, value_element in zip(children[::2], children[1::2]):
        if key_element.tag != "key":
            raise AuditError("OSUnserializeXML dict entry does not start with key")
        key = key_element.text or ""
        values[key] = _xml_value(value_element, ids)
    return values


def _target_records(root: ET.Element, ids: dict[str, ET.Element]) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for element in root.iter("dict"):
        values = _dict_values(element, ids)
        identifier = values.get("CFBundleIdentifier")
        if identifier not in TARGET_BUNDLES:
            continue
        required = (
            "CFBundleExecutable",
            "_PrelinkExecutableLoadAddr",
            "_PrelinkExecutableSize",
            "_PrelinkBundlePath",
            "CFBundleVersion",
        )
        if any(values.get(key) in (None, "") for key in required):
            continue
        try:
            load_address = int(str(values["_PrelinkExecutableLoadAddr"]), 0)
            executable_size = int(str(values["_PrelinkExecutableSize"]), 0)
        except ValueError as exc:
            raise AuditError(f"invalid numeric prelink metadata for {identifier}") from exc
        records.append(
            {
                "bundle_identifier": identifier,
                "executable": values["CFBundleExecutable"],
                "load_address": f"0x{load_address:x}",
                "size": executable_size,
                "bundle_path": values["_PrelinkBundlePath"],
                "version": values["CFBundleVersion"],
            }
        )
    by_identifier: dict[object, dict[str, object]] = {}
    for record in records:
        identifier = record["bundle_identifier"]
        if identifier in by_identifier:
            raise AuditError(f"duplicate target prelink bundle: {identifier}")
        by_identifier[identifier] = record
    missing = [identifier for identifier in TARGET_BUNDLES if identifier not in by_identifier]
    if missing:
        raise AuditError("missing target prelink bundle(s): " + ", ".join(missing))
    return [by_identifier[identifier] for identifier in TARGET_BUNDLES]


def audit_kernelcache(path: pathlib.Path, expected_sha256: str) -> dict[str, object]:
    expected = expected_sha256.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise AuditError("--expected-sha256 must be 64 hexadecimal characters")
    data, actual_sha256 = _read_kernelcache(path)
    if actual_sha256 != expected:
        raise AuditError(
            f"kernelcache SHA-256 mismatch: expected {expected}, got {actual_sha256}"
        )
    section = _prelink_info_section(data)
    root, ids = _parse_prelink_xml(section)
    kernelcache_uuid = _macho_uuid(data, 0, label="kernelcache")
    ascii_strings = [match for match in PRINTABLE_STRING_RE.findall(data) if b"IOHID" in match]
    stock_pin_match = actual_sha256 == PINNED_STOCK_20H392_SHA256
    targets = _target_records(root, ids)
    iohid_record = next(
        record for record in targets if record["bundle_identifier"] == TARGET_BUNDLES[0]
    )
    try:
        (
            text_exec_identity,
            symtab_symbol_count,
            iohid_family_uuid,
            binary_internal,
        ) = _iohid_family_internal_evidence(data, iohid_record)
    except EvidenceUnavailable as exc:
        unavailable_reason = f"IOHIDFamily __TEXT_EXEC identity unavailable: {exc}"
        text_exec_identity = _unavailable_text_exec_identity(unavailable_reason)
        binary_internal = _unavailable_binary_internal(unavailable_reason)
        symtab_symbol_count = None
        iohid_family_uuid = None
    return {
        "abi_contract": _abi_contract(
            actual_sha256,
            stock_pin_match,
            kernelcache_uuid,
            text_exec_identity,
            symtab_symbol_count,
            iohid_family_uuid,
        ),
        "abi_qualification": "UNQUALIFIED",
        "ascii_string_count": len(ascii_strings),
        "binary_internal": binary_internal,
        "expected_sha256": expected,
        "file_sha256": actual_sha256,
        "iohid_family_text_exec": text_exec_identity,
        "iohid_substring_occurrences": data.count(b"IOHID"),
        "kernelcache_size": len(data),
        "mach_o": {"architecture": "arm64", "format": "Mach-O 64-bit"},
        "prelink_info": {
            "section": "__PRELINK_INFO.__info",
            "xml_id_count": len(ids),
        },
        "stock_metadata_evidence": stock_pin_match,
        "stock_kernelcache_pin": {
            "sha256": PINNED_STOCK_20H392_SHA256,
            "matched": stock_pin_match,
        },
        "targets": targets,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", required=True, type=pathlib.Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument(
        "--require-abi-contract",
        action="store_true",
        help="exit 3 when the private IOHIDDevice ABI contract is incomplete",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = audit_kernelcache(args.kernelcache, args.expected_sha256)
    except AuditError as exc:
        print(f"audit-20h392-hid-abi: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.require_abi_contract and not result["abi_contract"]["contract_complete"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
