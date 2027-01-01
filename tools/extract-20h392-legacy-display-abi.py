#!/usr/bin/env python3
"""Extract read-only IOMobileGraphicsFamily ABI evidence from the pinned 20H392 image."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("../unixnu-src/drivers/GopFramebuffer/NativeLegacyDisplay.cpp")
STOCK = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
REPORT = ROOT / "reports/m8-pre-20h392-display-abi.json"
OUTPUT = Path("/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/m8-pre-gop-arm64")
PINNED_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
BUNDLE = "com.apple.iokit.IOMobileGraphicsFamily"
LEGACY = "IOMobileFramebufferLegacy"
META_CTOR = "__ZN11OSMetaClassC2EPKcPKS_j"
RET = 0xd65f03c0


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def bl(pc, word):
    require(word >> 26 == 0b100101, f"expected BL at {pc:#x}")
    return pc + 4 * sign_extend(word & 0x3ffffff, 26)


def adrp_page(pc, word):
    immediate = ((word >> 3) & 0x1ffffc) | ((word >> 29) & 3)
    return (pc & ~4095) + (sign_extend(immediate, 21) << 12)


def address_pair(pc, page, use, register, *, load=False):
    opcode = 0xf9400000 if load else 0x91000000
    if (page & 0x9f00001f != 0x90000000 | register
            or use & 0xffc003ff != opcode | register << 5 | register):
        return None
    return adrp_page(pc, page) + ((use >> 10) & 4095) * (8 if load else 1)


class Image:
    def __init__(self, data, macho):
        self.data = data
        self.macho = macho
        self.segments, self.symtab = macho["_parse_macho_segments"](
            data, 0, label="kernelcache", allowed_filetypes=(macho["MH_EXECUTE"],)
        )

    def offset(self, va, size):
        return self.macho["_file_offset_for_va"](self.segments, va, size, label=BUNDLE)

    def read(self, va, fmt):
        fmt = "<" + fmt
        return struct.unpack_from(fmt, self.data, self.offset(va, struct.calcsize(fmt)))

    def cstring(self, va, bounds):
        require(in_range(va, bounds), f"class string {va:#x} outside __cstring")
        start = self.offset(va, 1)
        end = self.data.index(b"\0", start, start + bounds[1] - va)
        return self.data[start:end].decode("ascii")

    def stub(self, va, stubs, got):
        require(in_range(va, stubs) and va + 12 <= stubs[1], f"call {va:#x} outside __stubs")
        page, load, jump = self.read(va, "3I")
        slot = address_pair(va, page, load, 16, load=True)
        require(slot is not None and in_range(slot, got) and jump == 0xd61f0200,
                f"unexpected ARM64 import stub at {va:#x}")
        return slot, self.read(slot, "Q")[0]


def in_range(address, bounds):
    return bounds[0] <= address < bounds[1]


def bundle_layout(image):
    macho, data = image.macho, image.data
    root, ids = macho["_parse_prelink_xml"](macho["_prelink_info_section"](data))
    records = []
    for element in root.iter("dict"):
        fields = macho["_dict_values"](element, ids)
        if fields.get("CFBundleIdentifier") == BUNDLE and "_PrelinkExecutableLoadAddr" in fields:
            records.append(fields)
    require(len(records) == 1 and records[0]["CFBundleVersion"] == "343.0.0",
            f"expected exactly one prelinked {BUNDLE} 343.0.0")
    record = records[0]
    va = int(record["_PrelinkExecutableLoadAddr"], 0)
    header = image.offset(va, 32)
    segments, symtab = macho["_parse_macho_segments"](
        data, header, label=BUNDLE, allowed_filetypes=(macho["MH_KEXT_BUNDLE"], macho["MH_EXECUTE"])
    )
    sections = {item["name"]: item for item in macho["_embedded_file_backed_sections"](
        data, image.segments, segments, label=BUNDLE
    )}
    count = macho["_embedded_symtab_symbol_count"](data, header, symtab, label=BUNDLE)
    return {
        "bundle_identifier": BUNDLE,
        "bundle_version": record["CFBundleVersion"],
        "load_address": hex(va),
        "header_file_offset": header,
        "uuid": macho["_macho_uuid"](data, header, label=BUNDLE),
        "lc_symtab": {"command_count": int(symtab is not None), "symbol_count": count,
                      "status": "absent" if count is None else "stripped" if count == 0 else "present"},
        "sections": sections,
    }, segments


def section_range(layout, name):
    section = layout["sections"][name]
    start = int(section["vm_address"], 16)
    return start, start + section["size"]


def registration(image, helper, init, entry, ranges, symbols):
    text, strings, data, const, stubs, got = ranges
    require(in_range(helper, text), f"initializer helper {helper:#x} outside __text")
    prologue, frame, page, add, call, pop, ret = image.read(helper, "7I")
    meta = address_pair(helper + 8, page, add, 0)
    require((prologue, frame) == (0xa9bf7bfd, 0x910003fd) and meta is not None,
            f"unknown initializer helper at {helper:#x}")
    thunk = bl(helper + 16, call)
    if in_range(thunk, stubs):
        # The other module initializer helper interns the literal "setActive".
        _, target = image.stub(thunk, stubs, got)
        # The second instruction is STR x0, [x8, #imm] rather than LDR x8.
        require(pop & 0x9f00001f == 0x90000008 and ret & 0xffc003ff == 0xf9000100,
                f"unknown symbol initializer store at {helper:#x}")
        storage = adrp_page(helper + 20, pop) + ((ret >> 10) & 4095) * 8
        require(image.cstring(meta, strings) == "setActive"
                and symbols.get("__ZN8OSSymbol11withCStringEPKc") == target
                and in_range(storage, data)
                and image.read(helper + 28, "2I") == (0xa8c17bfd, RET),
                f"unclassified non-metaclass initializer helper at {helper:#x}")
        return {"initializer": hex(init), "helper": hex(helper), "literal": "setActive",
                "callee": hex(target), "storage": hex(storage)}
    require(in_range(meta, data) and meta % 8 == 0 and in_range(thunk, text)
            and (pop, ret) == (0xa8c17bfd, RET), f"invalid metaclass wrapper at {helper:#x}")
    words = image.read(thunk, "11I")
    require(words[:6] == (0xd10083ff, 0xa9017bfd, 0x910043fd, 0xf90007e0, 0xf94007e0, 0xf90003e0)
            and words[7:] == (0xf94003e0, 0xa9417bfd, 0x910083ff, RET),
            f"unknown metaclass constructor thunk at {thunk:#x}")
    ctor = bl(thunk + 24, words[6])
    require(in_range(ctor, text), f"metaclass constructor {ctor:#x} outside __text")

    # The observed constructor spills x0, then sets x1 (name), x2 (parent),
    # and w3 (instance size). After the OSMetaClass call it installs its own vptr.
    words = image.read(ctor, "22I")
    require(words[5:10] == (0x91004108, 0xf9000be8, 0xf81f83a0, 0xf85f83a0, 0xf90007e0)
            and words[16:] == (0xf94007e0, 0xf9400be8, 0xf9000008, 0xa9427bfd, 0x9100c3ff, RET),
            f"unknown metaclass constructor register flow at {ctor:#x}")
    name_va = address_pair(ctor + 40, *words[10:12], 1)
    parent = address_pair(ctor + 48, *words[12:14], 2)
    if parent is None:
        parent_slot = address_pair(ctor + 48, *words[12:14], 2, load=True)
        require(parent_slot is not None and in_range(parent_slot, got),
                f"unresolved parent metaclass at {ctor:#x}")
        parent = image.read(parent_slot, "Q")[0]
    meta_table = address_pair(ctor + 12, *words[3:5], 8)
    require(name_va is not None and words[14] & 0xffe0001f == 0x52800003
            and meta_table is not None and in_range(meta_table + 16, const)
            and image.read(meta_table, "2Q") == (0, 0),
            f"invalid metaclass constructor operands at {ctor:#x}")
    name = image.cstring(name_va, strings)
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name), f"invalid class name {name!r}")
    callsite = ctor + 60
    stub = bl(callsite, words[15])
    slot, callee = image.stub(stub, stubs, got)
    require(callee == symbols[META_CTOR], f"unverified OSMetaClass import at {stub:#x}")
    return {
        "name": name, "sizeof": (words[14] >> 5) & 0xffff,
        "metaclass": hex(meta), "metaclass_vptr": hex(meta_table + 16),
        "super_metaclass": hex(parent), "name_vm_address": hex(name_va),
        "initializer_entry": hex(entry), "initializer": hex(init),
        "initializer_helper": hex(helper), "metaclass_constructor_thunk": hex(thunk),
        "metaclass_constructor": hex(ctor), "sizeof_instruction": hex(ctor + 56),
        "osmetaclass_call": hex(callsite), "osmetaclass_stub": hex(stub), "osmetaclass_got_slot": hex(slot),
    }


def registrations(image, layout, segments, symbols):
    init_start, init_end = section_range(layout, "__DATA_CONST.__mod_init_func")
    data = image.macho["_unique_segment"](segments, "__DATA", label=BUNDLE)
    ranges = (
        section_range(layout, "__TEXT_EXEC.__text"), section_range(layout, "__TEXT.__cstring"),
        (data["vmaddr"], data["vmaddr"] + data["vmsize"]),
        section_range(layout, "__DATA_CONST.__const"), section_range(layout, "__TEXT_EXEC.__stubs"),
        section_range(layout, "__DATA_CONST.__got"),
    )
    require((init_end - init_start) % 8 == 0, "unaligned initializer pointer table")
    classes, other = [], []
    for entry in range(init_start, init_end, 8):
        init, = image.read(entry, "Q")
        require(in_range(init, ranges[0]) and image.read(init, "2I") == (0xa9bf7bfd, 0x910003fd),
                f"unexpected initializer at {init:#x}")
        pc = init + 8
        while in_range(pc, ranges[0]):
            word, = image.read(pc, "I")
            if word == 0xa8c17bfd:
                require(image.read(pc + 4, "I")[0] == RET, f"initializer lacks RET at {pc:#x}")
                break
            result = registration(image, bl(pc, word), init, entry, ranges, symbols)
            (classes if "name" in result else other).append(result)
            pc += 4
        else:
            raise ValueError(f"unterminated initializer at {init:#x}")
    return classes, other, (init_end - init_start) // 8


def vtables(image, layout, segments, classes, symbols):
    text, text_end = section_range(layout, "__TEXT_EXEC.__text")
    const, const_end = section_range(layout, "__DATA_CONST.__const")
    executable = image.macho["_executable_vm_ranges"](image.segments, segments)

    def is_code(pointer):
        return pointer % 4 == 0 and image.macho["_is_executable_pointer"](pointer, executable)

    # Calibrate the inherited getMetaClass index from two named kernel symbols.
    getter = symbols["__ZNK9IOService12getMetaClassEv"]
    base = symbols["__ZTV9IOService"] + 16
    require(image.read(base - 16, "2Q") == (0, 0), "invalid kernel IOService vtable header")
    cursor = base
    matches = []
    while is_code(pointer := image.read(cursor, "Q")[0]):
        if pointer == getter:
            matches.append((cursor - base) // 8)
        cursor += 8
    require(len(matches) == 1, "unable to identify inherited getMetaClass slot")
    index, = matches

    starts, secondary_writes = {}, {}
    # In this kext, instance vptr writes materialize table+16 in x8 and
    # restore x8 and this from the stack after the superclass constructor.
    text_off = image.offset(text, text_end - text)
    words = struct.unpack_from(f"<{(text_end - text) // 4}I", image.data, text_off)
    for i in range(len(words) - 4):
        page, add = words[i:i + 2]
        this_pc = text + 4 * i
        if words[i + 2:i + 4] == (0x91004108, 0xf90007e8):
            writes = (0xf94003e0, 0xf94007e8, 0xf9000008)
            for delta in range(4, 11):
                if words[i + delta:i + delta + len(writes)] == writes:
                    table = address_pair(this_pc, page, add, 8)
                    if table is not None and in_range(table + 16, (const, const_end)):
                        starts.setdefault(table + 16, []).append((this_pc, this_pc + 4 * (delta + 2)))
                    break
            continue
        # The multiple-inheritance constructor materializes two address points
        # from the same table and stores them at this+0 and this+16.
        if (words[i + 2:i + 4] != (0x91004109, 0xf9000be9)
                or words[i + 4] & 0xffc003ff != 0x91000108
                or words[i + 5:i + 6] != (0xf9000fe8,)
                or words[i + 15:i + 20] != (0xf94007e0, 0xf9400be9, 0xf9400fe8, 0xf9000009, 0xf9000808)):
            continue
        table = address_pair(this_pc, page, add, 8)
        require(table is not None and in_range(table + 16, (const, const_end)),
                f"invalid multiple-inheritance vptr at {this_pc:#x}")
        starts.setdefault(table + 16, []).append((this_pc, this_pc + 72))
        secondary_writes[table + 16] = (table + ((words[i + 4] >> 10) & 4095), this_pc + 76)

    by_meta = {int(row["metaclass"], 16): row for row in classes}
    targets_by_meta = {}
    pure = symbols["___cxa_pure_virtual"]
    kernel_symbol_addresses = set(symbols.values())
    def read_slots(start):
        cursor = start
        slots = []
        while cursor + 8 <= const_end and is_code(pointer := image.read(cursor, "Q")[0]):
            slots.append(pointer)
            cursor += 8
        return slots, cursor

    for vp, writes in starts.items():
        target, = image.read(vp + 8 * index, "Q")
        if not in_range(target, (text, text_end - 23)):
            continue
        push, spill, page, add, pop, ret = image.read(target, "6I")
        if (push, spill, pop, ret) != (0xd10043ff, 0xf90007e0, 0x910043ff, RET):
            continue
        meta = address_pair(target + 8, page, add, 0)
        if meta not in by_meta:
            continue
        require(meta not in targets_by_meta and image.read(vp - 16, "2Q") == (0, 0),
                f"ambiguous instance vptr for {by_meta[meta]['name']}")
        slots, cursor = read_slots(vp)
        group_end = cursor
        if vp in secondary_writes:
            secondary, store = secondary_writes[vp]
            require(secondary == cursor + 16 and image.read(cursor, "qQ") == (-16, 0),
                    "invalid secondary vtable header")
            secondary_slots, group_end = read_slots(secondary)
            require(secondary_slots, "empty secondary vtable")
            by_meta[meta]["secondary_vtable"] = {
                "vptr": hex(secondary), "object_offset": 16, "vtable_slot_count": len(secondary_slots),
                "vptr_stored_at": hex(store),
            }
        # For this image the next table is the same class's metaclass table.
        require(group_end + 24 <= const_end and image.read(group_end, "3Q") == (0, 0, 0)
                and group_end + 24 == int(by_meta[meta]["metaclass_vptr"], 16),
                f"unverified vtable boundary for {by_meta[meta]['name']}")
        targets_by_meta[meta] = slots
        by_meta[meta].update(
            vptr=hex(vp), vtable_start=hex(vp - 16), vtable_end_exclusive=hex(cursor),
            vtable_slot_count=len(slots), vtable_sha256=hashlib.sha256(struct.pack(f"<{len(slots)}Q", *slots)).hexdigest(),
            get_metaclass_target=hex(target), get_metaclass_slot=index,
            instance_vptr_writes=[{"materialized_at": hex(at), "stored_at": hex(store)} for at, store in writes],
            pure_virtual_slots=[i for i, pointer in enumerate(slots) if pointer == pure],
            slots_with_top_level_symbol_address=sum(pointer in kernel_symbol_addresses for pointer in slots),
        )
    require(targets_by_meta.keys() == by_meta.keys(), "missing anchored instance vtable")
    for meta, row in by_meta.items():
        parent = targets_by_meta.get(int(row["super_metaclass"], 16))
        if parent:
            row["inherited_slot_targets_changed"] = [
                i for i, (before, after) in enumerate(zip(parent, targets_by_meta[meta])) if before != after
            ]
    return index


def source_contract(path):
    raw = path.read_bytes()
    content = re.sub(r"//[^\n]*|/\*.*?\*/", lambda m: "\n" * m[0].count("\n"),
                     raw.decode("utf-8"), flags=re.S)

    def references(pattern, *, preprocessor=True):
        found = {}
        for line, text in enumerate(content.splitlines(), 1):
            if not preprocessor and text.lstrip().startswith("#"):
                continue
            for name in sorted(set(re.findall(pattern, text))):
                found.setdefault(name, []).append(line)
        return found

    return {
        "path": str(SOURCE),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "header": "OriginalLegacyFramebufferABI.h",
        "base_and_request_types": references(r"\b(?:IOMobileFramebufferLegacy|OriginalLegacy\w+Request)\b"),
        "configuration_macros": references(r"\bNATIVE_LEGACY_[A-Z_]+\b"),
        "layout_offsets": references(r"\bk(?:Request|Legacy|Notify)[A-Z]\w*\b"),
        "qualified_base_calls": references(r"\bIOMobileFramebufferLegacy::(\w+)\("),
        "framebuffer_helpers": references(
            r"\b(applyStateRequest|pendingSwapRequest|activateOnlyPendingSwap|"
            r"installBootDimensions|getDisplayDimensions|installDefaultSurface)\("
        ),
        "named_overrides": references(r"\b(\w+)\([^()]*\)\s+override\b", preprocessor=False),
        "structors_macro": references(r"\b(OSDeclareDefaultStructors|OSDefineMetaClassAndStructors)\("),
        "layout_requirements": (
            "The base class declaration must preserve instance extent, alignment, inheritance, "
            "structors and virtual order. NATIVE_LEGACY_LEAVES expands to opaque slot overrides. "
            "The two request types, field offsets and framebuffer helpers need independent ABI evidence."
        ),
        "scope": "Usage in NativeLegacyDisplay.cpp, including conditional branches. "
                 "NativeLegacyRequest.h supplies local scalar helpers. Names, signatures and slot "
                 "comments in the driver are source requirements, not proofs of the stock binary ABI.",
    }


def extract(kernelcache, source=ROOT / SOURCE):
    data = kernelcache.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == PINNED_SHA256,
            f"kernelcache SHA-256 mismatch: expected {PINNED_SHA256}, got {digest}")

    macho = runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py"))
    read_symbols = runpy.run_path(str(ROOT / "tools/recover-20h392-hid-device-abi.py"))["_symbols"]
    image = Image(data, macho)
    symbols = {name: va for name, kind, _, va in read_symbols(data, image.symtab)
               if kind & 0xee == 0x0e}
    layout, segments = bundle_layout(image)
    classes, other, total = registrations(image, layout, segments, symbols)
    names = {row["metaclass"]: row["name"] for row in classes}
    require(len(names) == len(classes) == len({row["name"] for row in classes}),
            "duplicate metaclass registration")
    kernel_metaclasses = {
        hex(va): match[1] for symbol, va in symbols.items()
        if (match := re.fullmatch(r"__ZN\d+([A-Za-z_]\w*)10gMetaClassE", symbol))
    }
    for row in classes:
        parent = row["super_metaclass"]
        row["superclass"] = names.get(parent, kernel_metaclasses.get(parent))
    get_meta_slot = vtables(image, layout, segments, classes, symbols)
    checks = (LEGACY, "IOMobileFramebuffer", "IOMobileFramebufferAP", "AppleCLCD2")
    start, end = section_range(layout, "__TEXT.__cstring")
    begin = image.offset(start, end - start)
    strings = set(data[begin:begin + end - start].split(b"\0"))
    presence = {name: {"registered_by_bundle": name in names.values(),
                       "exact_cstring_in_bundle": name.encode() in strings} for name in checks}
    blocker = (
        "IOMobileFramebufferLegacy registers in this bundle, but its LC_SYMTAB has zero symbols. "
        "The registration and vtable bounds do not identify the required legacy virtual methods, "
        "their signatures, the opaque override slots or the request and object field offsets."
        if presence[LEGACY]["registered_by_bundle"]
        else "IOMobileFramebufferLegacy was not found in this bundle's metaclass registrations."
    )
    return {
        "schema_version": 1, "kernelcache": {"sha256": digest, "size": len(data), "build": "20H392",
                                             "path": str(STOCK.relative_to(ROOT.parent))},
        "bundle": layout,
        "registration_inventory": {"module_initializer_count": total, "class_count": len(classes),
                                   "other_initializer_calls": other,
                                   "osmetaclass_constructor": hex(symbols[META_CTOR])},
        "classes": sorted(classes, key=lambda row: row["name"]),
        "layout_evidence": {
            "sizeof": "The w3 argument to the stock OSMetaClass constructor stub, verified through its GOT slot.",
            "vptr": "Address point stored by an instance constructor, matched to its registered metaclass "
                    "through the getMetaClass getter.",
            "slots": "Consecutive executable pointers after the Itanium header, bounded by the next "
                     "metaclass table or a verified secondary table header. The count excludes ABI header words.",
            "symbol_scope": "The slot symbol count matches pointer addresses against the top-level kernel "
                            "symbol table. The embedded bundle has no symbols for qualifying legacy method signatures.",
        },
        "class_name_checks": presence, "kernel_get_metaclass_slot": get_meta_slot,
        "kernel_lc_symtab_symbol_count": image.symtab[1],
        "source_contract": source_contract(source),
        "status": "archive_blocked", "static_abi_qualified": False, "generated_header": None,
        "exact_blocker": blocker,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", type=Path, default=STOCK)
    parser.add_argument("--report", type=Path, default=REPORT)
    args = parser.parse_args(argv)
    report = args.report.resolve()
    if report != REPORT and (not report.is_relative_to(OUTPUT) or report.suffix != ".json"):
        parser.error("--report must be the repo ABI report or a JSON path inside the M8-pre output directory")
    try:
        result = extract(args.kernelcache)
        # Finish all input and ABI checks before opening even an existing report.
        report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (KeyError, OSError, ValueError, struct.error) as error:
        parser.exit(1, f"ABI extraction failed: {error}\n")
    print(f"{report}: {result['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
