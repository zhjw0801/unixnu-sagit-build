#!/usr/bin/env python3
"""Verify the offline Sagit 20H392 mobile display prototype and parent ABI."""

import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys
from typing import NamedTuple


GOP = runpy.run_path(str(Path(__file__).with_name("build-sagit-gop-framebuffer.py")))
EXTRACT = runpy.run_path(str(Path(__file__).with_name("extract-20h392-legacy-display-abi.py")))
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
PARENT_C2 = "__ZN19IOMobileFramebufferC2EPK11OSMetaClass"
PARENT_D2 = "__ZN19IOMobileFramebufferD2Ev"
SERVICE = "IOMobileFramebufferService"
STOCK_LEGACY = "IOMobileFramebufferLegacy"
SLIDE = -0x1000000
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
    classes = {row["name"]: row for row in display["classes"]}
    parent = classes[PARENT]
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
    return classes, slots


def stock_branch_references(stock, targets):
    """Find immediate B/BL references in the file-backed executable segments."""
    references = {target: [] for target in targets}
    segments = ("__TEXT_EXEC", "__PLK_TEXT_EXEC", "__KLD", "__LAST")
    for segment in stock.segments:
        if segment["name"] not in segments:
            continue
        offset, size = segment["fileoff"], segment["filesize"]
        words = struct.iter_unpack("<I", memoryview(stock.data)[offset:offset + size])
        for index, (word,) in enumerate(words):
            if word >> 26 in (0b000101, 0b100101):
                pc = segment["vmaddr"] + index * 4
                target = pc + 4 * EXTRACT["sign_extend"](word & 0x3ffffff, 26)
                if target in references:
                    references[target].append(pc)
    return references, segments


def replay_structors(stock_path, classes, wave3, manifest):
    data = stock_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == EXTRACT["PINNED_SHA256"] == manifest["original_sha256"],
            f"kernelcache SHA-256 mismatch: {digest}")
    require(manifest["slide"] == SLIDE, "unexpected Wave 3 slide")
    macho = runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py"))
    read_symbols = runpy.run_path(str(ROOT / "tools/recover-20h392-hid-device-abi.py"))["_symbols"]
    stock = EXTRACT["Image"](data, macho)
    layout, _ = EXTRACT["bundle_layout"](stock)
    require(layout["lc_symtab"]["symbol_count"] == 0, "expected stripped IOMobileGraphicsFamily")
    bounds = EXTRACT["section_range"]
    text = bounds(layout, "__TEXT_EXEC.__text")
    stubs = bounds(layout, "__TEXT_EXEC.__stubs")
    got = bounds(layout, "__DATA_CONST.__got")

    def code(address, count, extent=text):
        require(extent[0] <= address <= extent[1] - count * 4, f"code outside its section: {address:#x}")
        words = stock.read(address, f"{count}I")
        require(wave3.segment_bytes("__PLK_TEXT_EXEC", address + SLIDE, count * 4) ==
                struct.pack(f"<{count}I", *words), f"Wave 3 code differs at {address + SLIDE:#x}")
        return words, {
            "stock_address": hex(address),
            "stock_file_offset": stock.offset(address, count * 4),
            "wave3_address": hex(address + SLIDE),
            "words_le32": [f"0x{word:08x}" for word in words],
        }

    def constructor(entry, name):
        words, evidence = code(entry, 19)
        require(words[:3] == (0xd100c3ff, 0xa9027bfd, 0x910083fd) and words[5:12] == (
            0x91004108, 0xf90007e8, 0xf81f83a0, 0xf9000be1, 0xf85f83a0, 0xf90003e0, 0xf9400be1
        ) and words[13:] == (0xf94003e0, 0xf94007e8, 0xf9000008, 0xa9427bfd, 0x9100c3ff, 0xd65f03c0),
                f"{name}: unexpected ARM64 constructor register flow")
        table = EXTRACT["address_pair"](entry + 12, *words[3:5], 8)
        vptr = int(classes[name]["vptr"], 16)
        require(table == vptr - 16, f"{name}: constructor did not materialize its vptr")
        callee = EXTRACT["bl"](entry + 48, words[12])
        return callee, dict(evidence, call_at=hex(entry + 48), callee=hex(callee),
                            vptr=hex(vptr), vptr_store_at=hex(entry + 60))

    def imported(call_target, symbol):
        _, result = code(call_target, 3, stubs)
        slot, target = stock.stub(call_target, stubs, got)
        definitions = [(name, address) for name, kind, _, address in read_symbols(data, stock.symtab)
                       if kind & 0xee == N_SECT and name == symbol]
        require(definitions == [(symbol, target)], f"stock import does not resolve to {symbol}")
        bindings = [row for row in manifest["bindings"] if row["module"] == FAMILY and row["site"] == slot]
        wave3_target, = struct.unpack("<Q", wave3.segment_bytes("__PLK_DATA_CONST", slot + SLIDE, 8))
        wave3_definitions = [sym.address for sym in wave3.definitions() if wave3.name(sym) == symbol]
        require(len(bindings) == 1 and bindings[0]["kind"] == "kernel" and bindings[0]["target"] == target
                and bindings[0]["new_site"] == slot + SLIDE and bindings[0]["new_target"] == wave3_target
                and wave3_definitions == [wave3_target], f"Wave 3 import does not resolve to {symbol}")
        return dict(result, symbol=symbol, stock_got=hex(slot), stock_target=hex(target),
                    wave3_got=hex(slot + SLIDE), wave3_target=hex(wave3_target))

    # Start with each class's unique instance vptr store and replay the full
    # argument flow. The Legacy -> Service -> parent calls distinguish C2
    # from any complete-object constructor or metaclass constructor.
    ctor_entries = {}
    constructors = {}
    for name in (PARENT, SERVICE, STOCK_LEGACY):
        materialization, = classes[name]["instance_vptr_writes"]
        entry = int(materialization["materialized_at"], 16) - 12
        ctor_entries[name] = entry
        callee, evidence = constructor(entry, name)
        require(evidence["vptr_store_at"] == materialization["stored_at"], f"{name}: vptr store moved")
        constructors[name] = evidence
    parent_c2 = ctor_entries[PARENT]
    require([int(constructors[name]["callee"], 16) for name in (SERVICE, STOCK_LEGACY)] ==
            [parent_c2, ctor_entries[SERVICE]], "unexpected Legacy -> Service -> parent C2 chain")
    super_ctor = imported(int(constructors[PARENT]["callee"], 16), "__ZN9IOServiceC2EPK11OSMetaClass")

    # The three class vtables actually point to trap-only D1/D0 bodies.
    slots = {}
    for name in (PARENT, SERVICE, STOCK_LEGACY):
        vptr = int(classes[name]["vptr"], 16)
        entries = []
        for index, variant, expected in (
            (0, "D1", (0xd10043ff, 0xf90003e0, 0xf94003e8, 0xf90007e8, 0xd4200020)),
            (1, "D0", (0xd10043ff, 0xf90007e0, 0xd4200020)),
        ):
            site = vptr + index * 8
            address, = stock.read(site, "Q")
            words, body = code(address, len(expected))
            slid_pointer, = struct.unpack("<Q", wave3.segment_bytes("__PLK_DATA_CONST", site + SLIDE, 8))
            require(words == expected and slid_pointer == address + SLIDE, f"{name}: unexpected {variant} slot")
            entries.append(dict(body, variant=variant, stock_slot=hex(site), wave3_slot=hex(site + SLIDE)))
        slots[name] = entries

    # Find each wrapper with the candidate's full body modulo the BL
    # displacement. Neighbors alone cannot assign an exact stripped symbol.
    candidate = int(slots[PARENT][0]["stock_address"], 16) - 44
    words, _ = code(candidate, 11)
    require(words[:6] == (0xd10083ff, 0xa9017bfd, 0x910043fd, 0xf90007e0, 0xf94007e0, 0xf90003e0)
            and words[7:] == (0xf94003e0, 0xa9417bfd, 0x910083ff, 0xd65f03c0),
            "unexpected destructor-like wrapper beside the parent vtable targets")
    dtor_stub = EXTRACT["bl"](candidate + 24, words[6])
    super_dtor = imported(dtor_stub, "__ZN9IOServiceD2Ev")
    legacy_entry = int(slots[STOCK_LEGACY][0]["stock_address"], 16) - 44
    legacy_words, legacy_dtor = code(legacy_entry, 11)
    require(legacy_words[:6] == words[:6] and legacy_words[7:] == words[7:],
            "unexpected Legacy destructor register flow")
    service_entry = EXTRACT["bl"](legacy_entry + 24, legacy_words[6])
    service_words, service_dtor = code(service_entry, 13)
    require(service_words[:8] == (0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xf9000be0,
                                 0xf9400be8, 0xf90007e8, 0xf81f83a8, 0xf85f83a0)
            and service_words[9:] == (0xf94007e0, 0xa9427bfd, 0x9100c3ff, 0xd65f03c0)
            and EXTRACT["bl"](service_entry + 32, service_words[8]) == dtor_stub,
            "Legacy destructor path does not call through the Service wrapper to IOService::D2")
    text_size = text[1] - text[0]
    text_offset = stock.offset(text[0], text_size)
    family_code = data[text_offset:text_offset + text_size]
    prefix = struct.pack("<6I", *words[:6])
    wrappers = {}
    for match in re.finditer(re.escape(prefix), family_code):
        entry = text[0] + match.start()
        if entry % 4 or entry + 44 > text[1]:
            continue
        body = stock.read(entry, "11I")
        if (body[6] >> 26 == 0b100101 and EXTRACT["bl"](entry + 24, body[6]) == dtor_stub
                and body[7:] == words[7:]):
            wrappers[entry] = dict(code(entry, 11)[1], call_at=hex(entry + 24))
    references, segments = stock_branch_references(stock, [parent_c2, service_entry, *wrappers])
    require(references[parent_c2] == [ctor_entries[SERVICE] + 48], "parent C2 has unexpected direct branches")
    for entry, evidence in wrappers.items():
        evidence["direct_branch_references"] = [hex(pc) for pc in references[entry]]
        evidence["aligned_literal_file_offsets"] = [
            match.start() for match in re.finditer(re.escape(struct.pack("<Q", entry)), data)
            if match.start() % 8 == 0
        ]
    require(len(wrappers) > 1 and not references[candidate] and
            not wrappers[candidate]["aligned_literal_file_offsets"], "destructor attribution evidence changed")

    return {
        "constructor_c2": {
            "status": "proven",
            "symbol": PARENT_C2,
            "stock_address": hex(parent_c2),
            "wave3_address": hex(parent_c2 + SLIDE),
            "direct_branch_references": [hex(pc) for pc in references[parent_c2]],
            "constructors": constructors,
            "ioservice_import": super_ctor,
        },
        "destructor_d2": {
            "status": "unproven",
            "symbol": PARENT_D2,
            "stock_address": None,
            "wave3_address": None,
            "adjacent_candidate": hex(candidate),
            "direct_branch_scan_segments": list(segments),
            "exact_blocker": (
                "All six D1/D0 slots trap without calling a destructor or deallocator. "
                "The candidate has no direct branch or aligned literal pointer references, "
                "and a second wrapper has the same body apart from the BL displacement."
            ),
            "ioservice_import": super_dtor,
            "legacy_destructor_path": {
                "legacy": dict(legacy_dtor, call_at=hex(legacy_entry + 24), callee=hex(service_entry)),
                "service": dict(service_dtor, call_at=hex(service_entry + 32), callee=hex(dtor_stub),
                                direct_branch_references=[hex(pc) for pc in references[service_entry]]),
            },
            "matching_wrappers": list(wrappers.values()),
            "vtable_slots": slots,
        },
    }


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
            anchor = {PARENT_METACLASS: "metaclass", PARENT_C2: "constructor_c2", PARENT_D2: "destructor_d2"}.get(name)
            evidence = parent[anchor] if anchor else {}
            row["parent_address_evidence"] = {key: evidence.get(key) for key in ("stock_address", "wave3_address")}
        else:
            category = "unresolved"
        row["category"] = category
        counts[category] += 1
        rows[name] = row

    return {"undefined_count": len(undefined), "counts": counts, "symbols": rows}


def build():
    classes, stock_slots = read_parent_evidence()
    image = WAVE3_IMAGE.read_bytes()
    manifest = json.loads(WAVE3_MANIFEST.read_bytes())
    image_sha = hashlib.sha256(image).hexdigest()
    require(image_sha == manifest["candidate_sha256"] and len(image) == manifest["candidate_bytes"]
            and FAMILY in manifest["components"], "Wave 3 manifest does not match the candidate image")
    wave3 = MachO(image, 2)  # MH_EXECUTE
    parent = parent_addresses(classes[PARENT], stock_slots, wave3, manifest)
    parent.update(replay_structors(EXTRACT["STOCK"], classes, wave3, manifest))
    obj = verify_object(OBJECT)
    audit = audit_symbols(obj["undefined_symbols"], wave3, parent)
    return {
        "schema_version": 2,
        "status": "object_and_vtable_verified",
        "runtime_qualified": False,
        "registry_published": False,
        "build": {"target": GOP["TARGET"], "mode": "read_only_object_replay", "object_path": str(OBJECT)},
        "inputs": {
            "header": {"path": str(HEADER.relative_to(ROOT)), "sha256": GOP["sha"](HEADER)},
            "source": {"path": str(SOURCE.relative_to(ROOT)), "sha256": GOP["sha"](SOURCE)},
            "compile_record": {"path": str(RECIPE), "sha256": GOP["sha"](RECIPE)},
            "legacy_vtable_map": {"path": str(LEGACY.relative_to(ROOT)), "sha256": GOP["sha"](LEGACY)},
            "display_abi": {"path": str(DISPLAY_ABI.relative_to(ROOT)), "sha256": GOP["sha"](DISPLAY_ABI)},
            "stock_kernelcache": {"path": str(EXTRACT["STOCK"]), "sha256": manifest["original_sha256"]},
            "wave2_link_map": {"path": str(WAVE2_MAP), "sha256": GOP["sha"](WAVE2_MAP)},
            "wave3_image": {"path": str(WAVE3_IMAGE), "sha256": image_sha},
            "wave3_manifest": {"path": str(WAVE3_MANIFEST), "sha256": GOP["sha"](WAVE3_MANIFEST)},
        },
        "object": obj,
        "symbol_audit": audit,
        "parent_abi": parent,
    }


def main():
    try:
        report = build()
        require(not REPORT.is_symlink(), "unexpected ABI report symlink")
        REPORT.write_bytes(GOP["report_bytes"](report))
    except (OSError, ValueError, KeyError, StopIteration, struct.error) as error:
        print(f"mobile display build failed: {error}", file=sys.stderr)
        return 1

    obj = report["object"]
    print(f"{OBJECT}: {obj['bytes']} bytes, SHA-256 {obj['sha256']}")
    print(f"{obj['vtable']['symbol']}: {obj['vtable']['total']} slots; verified 168–251")
    print("Undefined symbols:", json.dumps(report["symbol_audit"]["counts"], sort_keys=True))
    c2 = report["parent_abi"]["constructor_c2"]
    print(f"Parent C2: {c2['stock_address']} stock, {c2['wave3_address']} Wave 3")
    print("Parent D2: unproven. Display link blocked.")
    print(REPORT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
