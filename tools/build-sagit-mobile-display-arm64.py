#!/usr/bin/env python3
"""Build and verify the offline Sagit 20H392 mobile display prototype."""

import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import NamedTuple


GOP = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))
ROOT = GOP["ROOT"]
TREE = GOP["TREE"]
RECIPE = TREE / GOP["RECIPE"]
OFFLINE = GOP["OFFLINE"]
OUT = OFFLINE / "m8-pre-mobile-display-arm64"
WAVE2_MAP = OFFLINE / "wave2-static/kernel-link.map"
WAVE3_IMAGE = OFFLINE / "m8-pre-wave3-display-prelink/kernel.macho"
WAVE3_MANIFEST = WAVE3_IMAGE.with_suffix(".json")
LEGACY = ROOT / "reports/m8-pre-20h392-legacy-vtable-map.json"
DISPLAY_ABI = ROOT / "reports/m8-pre-20h392-display-abi.json"
REPORT = ROOT / "reports/m8-pre-20h392-mobile-display-abi.json"
SOURCE = ROOT / "drivers/SagitNativeMobileDisplay.cpp"
HEADER = ROOT / "drivers/OriginalMobileFramebufferABI_20H392.h"
OBJECT = OUT / SOURCE.with_suffix(".o").name

CLASS = SOURCE.stem
CLASS_ENCODING = f"{len(CLASS)}{CLASS}"
VTABLE = f"__ZTV{CLASS_ENCODING}"
PARENT = "IOMobileFramebuffer"
FAMILY = "com.apple.iokit.IOMobileGraphicsFamily"
PARENT_METACLASS = f"__ZN{len(PARENT)}{PARENT}10gMetaClassE"
INHERITED_SLOTS = 168
TOTAL_SLOTS = 252
METHODS = {
    182: ("beforeExternalMethod", "v"),
    193: ("releaseClientState", "P12IOUserClient"),
    246: ("getDisplayDimensions", "PjS0_"),
}

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_BUILD_VERSION = 0x32
N_STAB = 0xe0
N_TYPE = 0x0e
N_EXT = 0x01
N_UNDF = 0x00
N_SECT = 0x0e
# r_extern and r_length=3, with r_pcrel=0 and ARM64_RELOC_UNSIGNED=0.
POINTER_RELOCATION_FLAGS = 0x0e000000


class Section(NamedTuple):
    segment: str
    name: str
    address: int
    size: int
    offset: int
    relocations: int
    relocation_count: int


class Symbol(NamedTuple):
    string_index: int
    kind: int
    section: int
    address: int


def require(condition, message):
    if not condition:
        raise ValueError(message)


class MachO:
    """Read the ARM64 Mach-O load commands, symbol table and section relocations."""

    def __init__(self, data, file_type):
        magic, cpu, subtype, kind, count, size, _, _ = struct.unpack_from("<8I", data)
        require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x0100000c, 0, file_type),
                f"unexpected ARM64 Mach-O header for file type {file_type}")
        self.data = data
        self.sections = []
        self.segments = {}
        self.build_version = None
        symtab = None
        position = 32
        end = position + size
        require(end <= len(data), "truncated Mach-O load commands")

        for _ in range(count):
            command, length = struct.unpack_from("<2I", data, position)
            require(8 <= length <= end - position, "invalid Mach-O load command size")
            if command == LC_SEGMENT_64:
                name, address, _, offset, file_size, _, _, sections, _ = struct.unpack_from(
                    "<16sQQQQiiII", data, position + 8)
                require(length == 72 + sections * 80 and offset + file_size <= len(data),
                        "invalid Mach-O segment")
                self.segments[name.rstrip(b"\0").decode()] = (address, offset, file_size)
                for index in range(sections):
                    fields = struct.unpack_from("<16s16sQQ8I", data, position + 72 + index * 80)
                    name, segment = (field.rstrip(b"\0").decode() for field in fields[:2])
                    address, size, offset, _, relocations, relocation_count = fields[2:8]
                    self.sections.append(Section(segment, name, address, size, offset,
                                                 relocations, relocation_count))
            elif command == LC_SYMTAB:
                require(length == 24 and symtab is None, "invalid Mach-O symbol table command")
                symtab = struct.unpack_from("<4I", data, position + 8)
            elif command == LC_BUILD_VERSION:
                require(length >= 24, "truncated Mach-O build version command")
                self.build_version = struct.unpack_from("<3I", data, position + 8)
            position += length

        require(position == end and symtab is not None, "incomplete Mach-O load commands")
        offset, count, self.strings, string_size = symtab
        self.strings_end = self.strings + string_size
        require(offset + 16 * count <= len(data) and self.strings_end <= len(data),
                "truncated Mach-O symbol table")
        self.symbols = [
            Symbol(string, kind, section, address)
            for string, kind, section, _, address in
            struct.iter_unpack("<IBBHQ", memoryview(data)[offset:offset + 16 * count])
        ]

    def name(self, symbol):
        start = self.strings + symbol.string_index
        end = self.data.find(b"\0", start, self.strings_end)
        require(end >= 0, "unterminated Mach-O symbol name")
        return self.data[start:end].decode(errors="replace")

    def definitions(self):
        return (symbol for symbol in self.symbols
                if symbol.kind & (N_STAB | N_TYPE) == N_SECT)

    def section(self, symbol):
        require(1 <= symbol.section <= len(self.sections), "invalid Mach-O symbol section")
        return self.sections[symbol.section - 1]

    def segment_bytes(self, name, address, size):
        start, offset, file_size = self.segments[name]
        delta = address - start
        require(0 <= delta <= file_size - size, f"{address:#x} is outside file-backed {name}")
        return self.data[offset + delta:offset + delta + size]

    def section_relocations(self, section):
        end = section.relocations + section.relocation_count * 8
        require(end <= len(self.data), "truncated Mach-O relocation table")
        return struct.iter_unpack("<II", memoryview(self.data)[section.relocations:end])


def verify_object(path):
    data = path.read_bytes()
    image = MachO(data, 1)  # MH_OBJECT
    require(image.build_version is not None and image.build_version[:2] == (2, 16 << 16),
            "object deployment target is not iOS 16.0")
    definitions = list(image.definitions())
    tables = [symbol for symbol in definitions if image.name(symbol) == VTABLE]
    require(len(tables) == 1, f"expected exactly one defined {VTABLE}")
    table = tables[0]
    section = image.section(table)
    section_end = section.address + section.size
    end = min((symbol.address for symbol in definitions
               if symbol.section == table.section and table.address < symbol.address <= section_end),
              default=section_end)
    start_offset = table.address - section.address
    end_offset = end - section.address
    require(0 <= start_offset < end_offset and section.offset + end_offset <= len(data),
            "vtable is outside its Mach-O section")

    # Bound the table independently by the next symbol, then count every pointer
    # relocation in that range. The two Itanium header words and the Apple kext
    # trailing null are data words without relocations.
    relocations = {}
    for offset, attributes in image.section_relocations(section):
        if start_offset <= offset < end_offset:
            symbol_index = attributes & 0xffffff
            require(attributes & 0xff000000 == POINTER_RELOCATION_FLAGS and
                    symbol_index < len(image.symbols) and offset not in relocations,
                    f"invalid or duplicate vtable relocation at {offset:#x}")
            relocations[offset] = image.symbols[symbol_index]

    address_point = start_offset + 16
    total = len(relocations)
    require(total == TOTAL_SLOTS, f"{VTABLE} has {total} vtable slots, expected {TOTAL_SLOTS}")
    require(sorted(relocations) == list(range(address_point, address_point + 8 * total, 8)),
            "vtable pointer relocations are not consecutive from the Itanium address point")
    require(end_offset - address_point - 8 * total == 8 and
            not any(data[section.offset + start_offset:section.offset + end_offset]),
            "expected zero ABI header, zero relocation addends and one trailing null word")

    added_slots = {}
    for slot in range(INHERITED_SLOTS, total):
        method, parameters = METHODS.get(slot, (f"unclassified{slot}", "v"))
        expected = f"__ZN{CLASS_ENCODING}{len(method)}{method}E{parameters}"
        target = relocations[address_point + 8 * slot]
        actual = image.name(target)
        require(actual == expected and target.kind & (N_STAB | N_TYPE) == N_SECT and
                image.section(target).segment == "__TEXT", f"slot {slot}: expected {expected}, got {actual}")
        added_slots[str(slot)] = {"method": method, "symbol": actual, "unclassified": slot not in METHODS}

    undefined = sorted({image.name(symbol) for symbol in image.symbols
                        if symbol.kind & (N_STAB | N_TYPE | N_EXT) == (N_UNDF | N_EXT)
                        and symbol.address == 0})
    return {
        "name": path.name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "target": GOP["TARGET"],
        "undefined_symbols": undefined,
        "vtable": {
            "symbol": VTABLE,
            "section": f"{section.segment},{section.name}",
            "section_offset": start_offset,
            "symbol_extent_bytes": end_offset - start_offset,
            "pointer_bytes": 8,
            "header_words": 2,
            "trailing_null_words": 1,
            "total": total,
            "inherited": INHERITED_SLOTS,
            "slots": added_slots,
        },
    }


def read_parent_evidence():
    display = json.loads(DISPLAY_ABI.read_bytes())
    slot_map = json.loads(LEGACY.read_bytes())
    native = slot_map["native_mobile_display_abi"]
    parent = next(row for row in display["classes"] if row["name"] == PARENT)
    service = slot_map["kernel_base_anchors"]["IOService"]
    require(slot_map["abi_report"]["sha256"] == GOP["sha"](DISPLAY_ABI) and
            display["kernelcache"] == slot_map["kernelcache"] and native["stock"]["build"] == "20H392",
            "20H392 ABI reports do not describe the same stock kernel")
    require(native["stock"]["table"] == PARENT and native["stock"]["sizeof"] == parent["sizeof"] == 144
            and parent["superclass"] == "IOService" and service["slot_count"] == INHERITED_SLOTS
            and native["stock"]["slot_count"] == parent["vtable_slot_count"] == TOTAL_SLOTS,
            "20H392 parent layout disagrees with the prototype")
    proven = {entry["stock_slot"]: name for name, entry in native["methods"].items()
              if entry["status"] == "proven"}
    require(proven == {slot: method for slot, (method, _) in METHODS.items()},
            "20H392 named method slot evidence changed")
    slots = slot_map["vtables"][PARENT]["slots"]
    vptr = int(parent["vptr"], 16)
    require([int(row["entry_address"], 16) for row in slots] == list(range(vptr, vptr + 8 * TOTAL_SLOTS, 8))
            and int(parent["vtable_start"], 16) == vptr - 16
            and int(parent["vtable_end_exclusive"], 16) == vptr + 8 * TOTAL_SLOTS,
            "20H392 parent slot addresses disagree with the parent vptr")
    return parent, slots


def parent_addresses(parent, slots, wave3, manifest):
    vptr = int(parent["vptr"], 16)
    meta = int(parent["metaclass"], 16)
    family_bindings = [row for row in manifest["bindings"] if row["module"] == FAMILY]
    table_bindings = {row["site"]: row for row in family_bindings if vptr <= row["site"] < vptr + 8 * len(slots)}
    wave3_vptr = table_bindings[vptr]["new_site"]
    require(not any(wave3.segment_bytes("__PLK_DATA_CONST", wave3_vptr - 16, 16)),
            "Wave 3 parent vtable header mismatch")
    for slot, evidence in enumerate(slots):
        row = table_bindings[vptr + slot * 8]
        actual = struct.unpack("<Q", wave3.segment_bytes("__PLK_DATA_CONST", row["new_site"], 8))[0]
        require(row["new_site"] == wave3_vptr + slot * 8 and row["target"] == int(evidence["target"], 16)
                and row["new_target"] == actual, f"Wave 3 parent vtable binding mismatch at slot {slot}")

    meta_refs = [row for row in family_bindings if row["kind"] == "component" and row["target"] == meta]
    meta_targets = {row["new_target"] for row in meta_refs}
    require(len(meta_targets) == 1, "Wave 3 parent metaclass binding is missing or ambiguous")
    wave3_meta, = meta_targets
    data_extent, = (row for row in manifest["extents"] if row["module"] == FAMILY and row["segment"] == "__DATA")
    require(data_extent["va"] <= wave3_meta < data_extent["va"] + data_extent["size"] and
            all(struct.unpack("<Q", wave3.segment_bytes("__PLK_DATA_CONST", row["new_site"], 8))[0] == wave3_meta
                for row in meta_refs), "Wave 3 parent metaclass binding disagrees with the candidate image")

    return {
        "bundle": FAMILY,
        "stock_build": "20H392",
        "sizeof": parent["sizeof"],
        "metaclass": {"stock_address": hex(meta), "wave3_address": hex(wave3_meta),
                      "wave3_verified_references": len(meta_refs)},
        "vptr": {"stock_address": hex(vptr), "wave3_address": hex(wave3_vptr),
                 "wave3_verified_slots": len(slots)},
        "vtable_start": {"stock_address": parent["vtable_start"], "wave3_address": hex(wave3_vptr - 16)},
    }


def audit_symbols(undefined, wave3, parent):
    wanted = set(undefined)
    mapped = GOP["live_link_symbols"](WAVE2_MAP, wanted)
    exported = {}
    for symbol in wave3.definitions():
        if symbol.kind & N_EXT and (name := wave3.name(symbol)) in wanted:
            section = wave3.section(symbol)
            exported.setdefault(name, []).append({"address": hex(symbol.address), "segment": section.segment,
                                                   "section": section.name})

    counts = dict.fromkeys(("resolved_in_kernel", "requires_parent_glue", "unresolved"), 0)
    rows = {}
    parent_encoding = f"{len(PARENT)}{PARENT}"
    parent_prefixes = tuple(prefix + parent_encoding for prefix in ("__ZN", "__ZNK", "__ZTV", "__ZTI", "__ZTS"))
    for name in undefined:
        candidates = sorted(exported.get(name, []), key=lambda row: (row["address"], row["segment"], row["section"]))
        providers = mapped.get(name, [])
        row = {"wave2_map_objects": providers, "wave3_external_definitions": candidates}
        if providers and len(candidates) == 1 and not candidates[0]["segment"].startswith(("__PRELINK", "__PLK")):
            category = "resolved_in_kernel"
        elif name.startswith(parent_prefixes):
            category = "requires_parent_glue"
            if name == PARENT_METACLASS:
                addresses = {key: parent["metaclass"][key] for key in ("stock_address", "wave3_address")}
            else:
                # The stripped bundle evidence does not name the exact C2 or D2 entry point.
                addresses = {"stock_address": None, "wave3_address": None}
            row["parent_address_evidence"] = addresses
        else:
            category = "unresolved"
        row["category"] = category
        counts[category] += 1
        rows[name] = row

    return {"undefined_count": len(undefined), "counts": counts, "symbols": rows}


def build():
    parent, stock_slots = read_parent_evidence()
    image = WAVE3_IMAGE.read_bytes()
    manifest = json.loads(WAVE3_MANIFEST.read_bytes())
    image_sha = hashlib.sha256(image).hexdigest()
    require(image_sha == manifest["candidate_sha256"] and len(image) == manifest["candidate_bytes"]
            and FAMILY in manifest["components"], "Wave 3 manifest does not match the candidate image")
    wave3 = MachO(image, 2)  # MH_EXECUTE
    parent = parent_addresses(parent, stock_slots, wave3, manifest)

    require(OUT.resolve() == OUT and not REPORT.is_symlink(), "unexpected build or report symlink")
    OUT.mkdir(exist_ok=True)
    record = json.loads(RECIPE.read_text().strip().rstrip(","))
    with TemporaryDirectory(prefix="compile-", dir=OUT) as directory:
        stage = Path(directory)
        args = SimpleNamespace(out=stage, tree=TREE, legacy_abi_dir=None)
        private = GOP["private_recipe"](args, record)

        def xcrun(*arguments):
            return GOP["checked"](GOP["command"](["xcrun", "--sdk", "iphoneos", *arguments], stage)).strip()

        sdk = xcrun("--show-sdk-path")
        compiler = xcrun("--find", "clang")
        argv = GOP["compile_argv"](args, record, private, sdk, compiler, SOURCE, OBJECT.name)
        result = GOP["command"](argv, stage)
        GOP["checked"](result)
        staged_object = stage / OBJECT.name
        obj = verify_object(staged_object)
        audit = audit_symbols(obj["undefined_symbols"], wave3, parent)
        report = {
            "schema_version": 1,
            "status": "object_built_and_vtable_verified",
            "runtime_qualified": False,
            "registry_published": False,
            "build": {"target": GOP["TARGET"], "compile": result, "object_path": str(OBJECT)},
            "inputs": {
                "header": {"path": str(HEADER.relative_to(ROOT)), "sha256": GOP["sha"](HEADER)},
                "source": {"path": str(SOURCE.relative_to(ROOT)), "sha256": GOP["sha"](SOURCE)},
                "compile_record": {"path": str(RECIPE), "sha256": GOP["sha"](RECIPE)},
                "legacy_vtable_map": {"path": str(LEGACY.relative_to(ROOT)), "sha256": GOP["sha"](LEGACY)},
                "display_abi": {"path": str(DISPLAY_ABI.relative_to(ROOT)), "sha256": GOP["sha"](DISPLAY_ABI)},
                "wave2_link_map": {"path": str(WAVE2_MAP), "sha256": GOP["sha"](WAVE2_MAP)},
                "wave3_image": {"path": str(WAVE3_IMAGE), "sha256": image_sha},
                "wave3_manifest": {"path": str(WAVE3_MANIFEST), "sha256": GOP["sha"](WAVE3_MANIFEST)},
            },
            "object": obj,
            "symbol_audit": audit,
            "parent_abi": parent,
        }
        encoded = GOP["report_bytes"](report)
        staged_object.replace(OBJECT)
        REPORT.write_bytes(encoded)
    return report


def main():
    try:
        report = build()
    except (OSError, ValueError, KeyError, StopIteration, struct.error) as error:
        print(f"mobile display build failed: {error}", file=sys.stderr)
        return 1

    obj = report["object"]
    print(f"{OBJECT}: {obj['bytes']} bytes, SHA-256 {obj['sha256']}")
    print(f"{obj['vtable']['symbol']}: {obj['vtable']['total']} slots; verified 168–251")
    print("Undefined symbols:", json.dumps(report["symbol_audit"]["counts"], sort_keys=True))
    print(REPORT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
