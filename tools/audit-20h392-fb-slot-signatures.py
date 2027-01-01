#!/usr/bin/env python3
"""Recover pinned 20H392 framebuffer dispatch and stock base-class ABI evidence."""

from collections import Counter
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
SELECTOR_REPORT = ROOT / "reports/m8-pre-20h392-fb-selectors.json"
OUTPUT = ROOT / "reports/m8-pre-20h392-fb-slot-signatures.json"
REFERENCE = runpy.run_path(str(TOOLS / "audit-20h392-fb-selectors.py"))
ABI = REFERENCE["ABI"]
STOCK = REFERENCE["STOCK"]
LEGACY_MAP = REFERENCE["REFERENCE"]
sha256 = REFERENCE["sha256"]
require = REFERENCE["require"]
branch = REFERENCE["branch"]
read_bytes = REFERENCE["read_bytes"]

KERNEL_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
SELECTOR_SHA256 = "72abe8cdcdfeed1f36b3a9d662804630409ab6249fa046aca0eb6a5100d7068d"
FIELDS = (
    "checkScalarInputCount", "checkStructureInputSize",
    "checkScalarOutputCount", "checkStructureOutputSize",
)
DESCRIPTOR = struct.Struct("<Q4I")
VARIABLE = 0xffffffff
FAMILY = range(168, 252)
FRAMEBUFFER = "IOMobileFramebuffer"
PURE_SYMBOL = "___cxa_pure_virtual"
EXTERNAL_METHOD = (
    "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArguments"
    "P24IOExternalMethodDispatchP8OSObjectPv"
)
SAGIT_ANCHORS = {182: "beforeExternalMethod", 193: "releaseClientState", 246: "getDisplayDimensions"}
SELECTOR_ANCHORS = {
    6: ((3, 0, 0, 0), [176]), 8: ((0, 0, 2, 0), [246]),
    72: ((4, 0, 0, 0), [208, 209, 210]), 74: ((1, 0, 1, 64), [212]),
}
LLVM_LINE = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)$")


def pinned_bytes(path, digest):
    data = path.read_bytes()
    actual = sha256(data)
    require(actual == digest, f"{path.name} SHA-256 mismatch: {actual}")
    return data


def pointer_layout(image, bundle_segments, bundle_offset):
    """Verify that these pointer words have already been materialized as VAs."""
    rows = {}
    for name, header, segments in (
        ("kernelcache", 0, image.segments),
        ("IOMobileGraphicsFamily", bundle_offset, bundle_segments),
    ):
        count = struct.unpack_from("<I", image.data, header + 16)[0]
        offset = header + 32
        commands = {}
        for _ in range(count):
            command, size = struct.unpack_from("<II", image.data, offset)
            require(size >= 8, f"invalid Mach-O load command at {offset:#x}")
            commands[command] = offset
            offset += size

        thread_starts = [row["size"] for segment in segments for row in segment["sections"]
                         if row["name"] == "__thread_starts"]
        rebase_sizes = [struct.unpack_from("<I", image.data, commands[cmd] + 12)[0]
                        for cmd in (0x22, 0x80000022) if cmd in commands]
        has_chained = 0x80000034 in commands
        require(not has_chained and not any(thread_starts) and not any(rebase_sizes),
                f"{name}: unexpected fixup metadata in the pinned image")
        rows[name] = {
            "LC_DYLD_CHAINED_FIXUPS_present": has_chained,
            "thread_starts_section_sizes": thread_starts,
            "dyld_info_rebase_sizes": rebase_sizes,
        }
    return {"encoding": "materialized_unslid_va_or_zero", "mach_o": rows}


def llvm_asm(text, object_pc, original_pc):
    # Drop LLVM's temporary object labels and rebase its PC-relative operands.
    asm = " ".join(re.sub(r"\s*<[^>]*>", "", text.split(";")[0]).split())
    mnemonic = asm.split()[0]
    relative = (mnemonic in ("b", "bl", "cbz", "cbnz", "tbz", "tbnz", "adr", "adrp")
                or mnemonic.startswith("b.")
                or (mnemonic in ("ldr", "ldrsw", "prfm") and "[" not in asm and "#" not in asm))
    if relative:
        target = re.search(r"\b0x([0-9a-f]+)$", asm)
        require(target is not None, f"LLVM relative operand missing at {original_pc:#x}: {asm}")
        page_mask = ~4095 if mnemonic == "adrp" else -1
        delta = (int(target[1], 16) - (object_pc & page_mask)) & ((1 << 64) - 1)
        address = ((original_pc & page_mask) + delta) & ((1 << 64) - 1)
        asm = asm[:target.start()] + hex(address)
    return asm


class Disassembly:
    """Batch exact instruction words into a temp Mach-O and verify LLVM's raw columns."""

    def __init__(self, image):
        self.image = image
        self.words = {}
        self.instructions = {}

    def add(self, start, end):
        for address, (word,) in zip(range(start, end, 4),
                                    struct.iter_unpack("<I", read_bytes(self.image, start, end - start))):
            self.words[address] = word

    def decode(self):
        packed = sorted(self.words.items())
        assembly = [".text"]
        assembly.extend(f".long 0x{word:08x}" for _, word in packed)
        with tempfile.TemporaryDirectory(prefix="m8-fb-slot-disassembly-") as directory:
            source = Path(directory) / "evidence.s"
            obj = source.with_suffix(".o")
            source.write_text("\n".join(assembly) + "\n", encoding="ascii")
            subprocess.run(["clang", "-target", "arm64-apple-macos", "-c", source, "-o", obj],
                           check=True, capture_output=True, text=True)
            proc = subprocess.run(["objdump", "-d", obj], check=True, capture_output=True, text=True)
        require("file format mach-o arm64" in proc.stdout, "unexpected LLVM object format")
        decoded = [match.groups() for line in proc.stdout.splitlines() if (match := LLVM_LINE.match(line))]
        require(len(decoded) == len(packed), "LLVM did not decode every instruction word")
        for index, ((address, word), (offset, raw, asm)) in enumerate(zip(packed, decoded)):
            object_pc = int(offset, 16)
            require(object_pc == 4 * index and int(raw, 16) == word and "<unknown>" not in asm,
                    f"LLVM decode mismatch at {address:#x}: {raw} {asm}")
            self.instructions[address] = {
                "address": hex(address), "word": raw, "asm": llvm_asm(asm, object_pc, address),
            }

    def window(self, start, end):
        return [self.instructions[address] for address in range(start, end, 4)]


def stock_table(image, legacy, bundle, symbols, disassembly, is_code):
    prior = legacy["vtables"][FRAMEBUFFER]
    vptr = int(prior["vptr"], 16)
    table = int(prior["vtable_start"], 16)
    materialized = int(prior["instance_vptr_writes"][0]["materialized_at"], 16)
    stored = int(prior["instance_vptr_writes"][0]["stored_at"], 16)
    page, add, advance, spill = image.read(materialized, "4I")
    reload, store = image.read(stored - 4, "2I")
    require(ABI["address_pair"](materialized, page, add, 8) == table
            and (advance, spill, reload, store) == (0x91004108, 0xf90007e8, 0xf94007e8, 0xf9000008),
            "stock constructor does not materialize and store the expected vptr")
    disassembly.add(materialized, stored + 4)

    size = FAMILY.stop * 8
    lo, hi = ABI["section_range"](bundle, "__DATA_CONST.__const")
    require(lo <= table and vptr + size <= hi and vptr == table + 16
            and image.read(table, "2Q") == (0, 0)
            and prior["vtable_slot_count"] == FAMILY.stop
            and prior["diff"]["parent_slot_count"] == FAMILY.start
            and vptr + size == int(prior["vtable_end_exclusive"], 16),
            "stock vtable header, parent boundary, or extent mismatch")
    targets = read_bytes(image, vptr, size)
    require(sha256(targets) == prior["vtable_sha256"], "stock vtable digest mismatch")
    pure = symbols[PURE_SYMBOL]
    require(int(legacy["pure_virtual_anchor"]["address"], 16) == pure and is_code(pure),
            "stock pure-virtual symbol mismatch")

    rows = []
    for slot in FAMILY:
        address = vptr + slot * 8
        target = struct.unpack_from("<Q", targets, slot * 8)[0]
        legacy_slot = prior["slots"][slot]
        require(legacy_slot["index"] == slot and int(legacy_slot["entry_address"], 16) == address
                and int(legacy_slot["target"], 16) == target and legacy_slot["pure_virtual"] == (target == pure),
                f"stock slot {slot} does not match legacy vtable map")
        row = {"slot": slot, "byte_offset": slot * 8, "entry_address": hex(address),
               "target_va_unslid": hex(target) if target else None}
        if is_code(target):
            end = target
            stop = "instruction_limit"
            for pc in range(target, target + 24 * 4, 4):
                if not is_code(pc):
                    stop = "end_of_executable_mapping"
                    break
                end = pc + 4
                kind, _ = branch(pc, image.read(pc, "I")[0])
                if kind is not None:
                    stop = kind
                    break
            row.update(disassembly_end_exclusive=hex(end), disassembly_stop=stop)
            disassembly.add(target, end)
        rows.append(row)
    require(all(rows[slot - FAMILY.start]["target_va_unslid"] == hex(pure) for slot in SAGIT_ANCHORS),
            "stock targets for slots 182/193/246 are not the pure-virtual anchor")
    table_evidence = {
        "class": FRAMEBUFFER, "vtable_start": hex(table), "vptr": hex(vptr),
        "vtable_end_exclusive": hex(vptr + size), "vtable_sha256": sha256(targets),
        "vtable_slot_count": FAMILY.stop, "family_slot_count": len(FAMILY),
        "pure_virtual_symbol": PURE_SYMBOL, "pure_virtual_target": hex(pure),
        "constructor_vptr_write": {"materialized_at": hex(materialized), "stored_at": hex(stored)},
    }
    return table_evidence, rows


def base_behavior(snippet, *, pure):
    if pure:
        return {"classification": "pure_virtual_or_panic"}
    if not snippet:
        return {"classification": "null_or_unmapped"}

    # Accept only fully returning straight-line stack-only leaves with optional
    # constant construction. Any other effect remains a non-trivial implementation.
    frame = 0
    values = {}
    for row in snippet:
        asm = row["asm"]
        if alloc := re.fullmatch(r"sub sp, sp, #(0x[0-9a-f]+)", asm):
            frame += int(alloc[1], 16)
        elif free := re.fullmatch(r"add sp, sp, #(0x[0-9a-f]+)", asm):
            frame -= int(free[1], 16)
        elif spill := re.fullmatch(r"str ([wx])([0-7]), \[sp(?:, #(0x[0-9a-f]+))?\]", asm):
            if int(spill[3] or "0", 16) + (8 if spill[1] == "x" else 4) > frame:
                break
        elif move := re.fullmatch(r"mov ([wx])(\d+), #(0x[0-9a-f]+)", asm):
            values[int(move[2])] = (int(move[3], 16), 32 if move[1] == "w" else 64)
        elif keep := re.fullmatch(r"movk ([wx])(\d+), #(0x[0-9a-f]+), lsl #(\d+)", asm):
            register, shift = int(keep[2]), int(keep[4])
            width = 32 if keep[1] == "w" else 64
            if register not in values:
                break
            previous, _ = values[register]
            merged = (previous & ~(0xffff << shift)) | (int(keep[3], 16) << shift)
            values[register] = (merged & ((1 << width) - 1), width)
        elif mask := re.fullmatch(r"and ([wx])(\d+), [wx](\d+), #(0x[0-9a-f]+)", asm):
            register, src = int(mask[2]), int(mask[3])
            if src not in values:
                break
            values[register] = (values[src][0] & int(mask[4], 16), 32 if mask[1] == "w" else 64)
        elif asm == "ret" and frame == 0:
            if 0 not in values:
                return {"classification": "stack_only_return"}
            value, width = values[0]
            result = {"classification": "returns_constant", "constant": hex(value), "return_register_width": width}
            if value == 0xe00002c7 and width == 32:
                result["constant_name"] = "kIOReturnUnsupported"
            return result
        else:
            break
        if frame < 0:
            break
    return {"classification": "non_trivial_impl"}


def dispatch_layout(image, kernel_symbols, dispatch, disassembly):
    # The kernel function receives the descriptor in x3, then retains it in x22.
    # Each count/size is loaded in W form and tested against the all-ones sentinel.
    base = kernel_symbols[EXTERNAL_METHOD]
    require(image.read(base + 0x30, "I") == (0xaa0303f6,), "unexpected descriptor register")
    access = ((0x34, 0xb9400868), (0x4c, 0xb9400ed8),
              (0x154, 0xb94012c8), (0x16c, 0xb94016d8))
    for delta, load in access:
        sentinel = 0x3100051f if load & 31 == 8 else 0x3100071f
        require(image.read(base + delta, "2I") == (load, sentinel),
                f"kernel dispatch field load/compare mismatch at {base + delta:#x}")
    require(image.read(base + 0x1c8, "3I") == (0xf94002c3, 0xb4000143, 0xaa1503e0)
            and image.read(base + 0x1f0, "I") == (0xd61f0060,),
            "kernel dispatch function-pointer load/tail call mismatch")
    for start, end in ((0x30, 0x58), (0x154, 0x178), (0x1c8, 0x1f4)):
        disassembly.add(base + start, base + end)
    disassembly.add(REFERENCE["BOUNDS_PC"], REFERENCE["BOUNDS_PC"] + 12)
    disassembly.add(REFERENCE["TABLE_PC"] - 8, REFERENCE["TABLE_PC"] + 12)
    return {
        **dispatch,
        "fields": [{"name": "function", "offset": 0, "size": 8}] + [
            {"name": name, "offset": 8 + 4 * i, "size": 4, "kernel_check_pc": hex(base + offset)}
            for i, (name, (offset, _)) in enumerate(zip(FIELDS, access))
        ],
        "kernel_validator": {"symbol": EXTERNAL_METHOD, "entry_address": hex(base)},
        "variable_check": {"raw_u32": VARIABLE, "hex": hex(VARIABLE),
                           "structure_constant_name": "kIOUCVariableStructureSize",
                           "behavior": "The kernel skips the corresponding equality check."},
        "byte_order": "little",
    }


def selector_rows(image, previous, rechecked, disassembly, bundle_text):
    table = int(rechecked["dispatch_table"]["address"], 16)
    count = rechecked["dispatch_table"]["count"]
    require(count == len(previous["selectors"]) == 87
            and rechecked["dispatch_table"]["descriptor_size"] == DESCRIPTOR.size
            and previous == json.loads(REFERENCE["report_bytes"](rechecked)),
            "recomputed selector audit does not match the pinned report")
    table_data = read_bytes(image, table, count * DESCRIPTOR.size)
    rows, bodies = [], {}
    for index, (handler, *counts) in enumerate(DESCRIPTOR.iter_unpack(table_data)):
        prior = previous["selectors"][index]
        start = table + index * DESCRIPTOR.size
        require(index == prior["selector"] and hex(start) == prior["entry_address"]
                and (hex(handler) if handler else None) == prior["handler_va_unslid"]
                and (hex(handler + REFERENCE["SLIDE"]) if handler else None) == prior["handler_va_wave3"]
                and counts == [prior[key] for key in REFERENCE["FIELDS"]]
                and (not handler or handler % 4 == 0 and bundle_text[0] <= handler < bundle_text[1]),
                f"selector {index}: raw dispatch descriptor mismatch")
        row = {key: prior[key] for key in (
            "selector", "entry_address", "handler_va_unslid", "handler_va_wave3", "classification",
            "proven_slots", "provider_vtable_calls", "direct_bl_calls", "unresolved_transfers",
        )}
        row.update(zip(FIELDS, counts))
        row["raw_descriptor_hex"] = read_bytes(image, start, DESCRIPTOR.size).hex()
        row["function_pointer_raw_u64"] = f"0x{handler:016x}"
        row["variable_check_fields"] = [name for name, value in zip(FIELDS, counts) if value == VARIABLE]
        row["semantic_evidence"] = {"status": "unknown"}
        scans = [edge["wrapper_scan"] for edge in prior["direct_bl_calls"] if "wrapper_scan" in edge]
        if handler:
            scans.insert(0, prior["handler_scan"])
        row["disassembly_keys"] = list(dict.fromkeys(scan["entry"] for scan in scans))
        for scan in scans:
            key = scan["entry"]
            if key not in bodies:
                bodies[key] = {k: scan[k] for k in ("entry", "end_exclusive", "stop_reason")}
                disassembly.add(int(key, 16), int(scan["end_exclusive"], 16))
            require(bodies[key]["end_exclusive"] == scan["end_exclusive"], f"scan boundary changed at {key}")
        rows.append(row)
    for index, (counts, slots) in SELECTOR_ANCHORS.items():
        row = rows[index]
        require(tuple(row[key] for key in FIELDS) == counts and row["proven_slots"] == slots,
                f"selector {index}: expected counts or provider slots changed")
    return rows, bodies


def string_references(image, evidence, strings):
    references = []
    for row in evidence:
        if row["kind"] != "cstring_reference":
            continue
        pc, address = int(row["address"], 16), int(row["cstring_address"], 16)
        page, add = image.read(pc, "2I")
        require([f"{word:08x}" for word in (page, add)] == row["words"]
                and ABI["address_pair"](pc, page, add, add & 31) == address
                and image.cstring(address, strings) == row["string"],
                f"invalid string reference at {pc:#x}")
        references.append(row)
    return references


def anchor_callsites(image, prior_slots, bundle, disassembly):
    result = {}
    for slot, role in ((182, "shared_externalMethod_pre_dispatch"), (193, "userclient_stop")):
        evidence = prior_slots[slot]["evidence"]
        call = next(row for row in evidence if row["kind"] == "virtual_dispatch")
        loads = next(row for row in evidence if row["kind"] == "instructions"
                     and int(row["address"], 16) + 4 * len(row["words"]) == int(call["address"], 16))
        start = int(loads["address"], 16)
        pc = int(call["branch_address"], 16)
        after = next(row for row in evidence if row.get("address") == hex(pc + 4))
        end = pc + 4 + 4 * len(after["words"])
        expected = (*loads["words"], *call["words"], call["branch_word"], *after["words"])
        require(call["slot"] == slot and call["vptr_byte_offset"] == slot * 8
                and image.read(start, f"{len(expected)}I") == tuple(int(word, 16) for word in expected),
                f"slot {slot}: shared callsite mismatch")
        result[slot] = {"role": role, "start": start, "end": end, "callsite": hex(pc)}
        disassembly.add(start, end)
    strings = ABI["section_range"](bundle, "__TEXT.__cstring")
    return result, {slot: string_references(image, prior_slots[slot]["evidence"], strings) for slot in (193, 246)}


def dimensions_evidence(image, legacy, disassembly):
    target = int(legacy["vtables"]["IOMobileFramebufferLegacy"]["slots"][246]["target"], 16)
    # Match both field loads in the Legacy override and in the adjacent
    # property-publisher references. The same receiver offsets link the strings.
    override_offsets = (0x30, 0x58)
    reads = (0xb9545908, 0xb9545d08)
    for offset, read in zip(override_offsets, reads):
        require(image.read(target + offset, "I") == (read,), "Legacy dimension field load mismatch")
    disassembly.add(target, target + 0x70)
    return target, target + 0x70


def candidates(selectors, slot_rows):
    slots = {row["slot"]: row for row in slot_rows}
    priorities = {"returns_constant": 0, "stack_only_return": 0, "pure_virtual_or_panic": 1}
    rows = []
    for row in selectors:
        missing = [s for s in row["proven_slots"] if slots[s]["sagit"]["status"] == "unclassified_stub"]
        eligible_shape = (max(row[key] for key in (FIELDS[0], FIELDS[2])) <= 4
                          and max(row[key] for key in (FIELDS[1], FIELDS[3])) <= 64)
        if not missing or not eligible_shape or row["unresolved_transfers"]:
            continue
        classifications = {s: slots[s]["classification"] for s in missing}
        if not all(kind in priorities for kind in classifications.values()):
            continue
        rank = [max(priorities[kind] for kind in classifications.values()), len(row["proven_slots"]),
                row[FIELDS[1]] + row[FIELDS[3]], row[FIELDS[0]] + row[FIELDS[2]], row["selector"]]
        rows.append({
            "selector": row["selector"], "required_sagit_stub_slots": missing,
            "base_classifications": classifications, "dispatch_checks": [row[key] for key in FIELDS],
            "sort_key": rank,
        })
    return sorted(rows, key=lambda row: row["sort_key"])


def generate(kernelcache=STOCK, selector_report=SELECTOR_REPORT):
    raw = pinned_bytes(kernelcache, KERNEL_SHA256)
    previous = json.loads(pinned_bytes(selector_report, SELECTOR_SHA256))
    legacy_raw = LEGACY_MAP.read_bytes()
    legacy = json.loads(legacy_raw)
    require(legacy["kernelcache"]["sha256"] == KERNEL_SHA256, "legacy map kernelcache mismatch")
    macho = runpy.run_path(str(TOOLS / "audit-20h392-hid-abi.py"))
    image = ABI["Image"](raw, macho)
    bundle, segments = ABI["bundle_layout"](image)
    encoding = pointer_layout(image, segments, bundle["header_file_offset"])
    code = macho["_executable_vm_ranges"](image.segments, segments)

    def is_code(address):
        return address != 0 and address % 4 == 0 and macho["_is_executable_pointer"](address, code)

    symbols = runpy.run_path(str(TOOLS / "recover-20h392-hid-device-abi.py"))["_symbols"]
    kernel_symbols = {name: address for name, kind, _, address in symbols(raw, image.symtab)
                      if kind & 0xee == 0x0e and name in (EXTERNAL_METHOD, PURE_SYMBOL)}
    disassembly = Disassembly(image)
    rechecked = REFERENCE["generate"](kernelcache)
    table = dispatch_layout(image, kernel_symbols, rechecked["dispatch_table"], disassembly)
    selectors, bodies = selector_rows(image, previous, rechecked, disassembly,
                                      ABI["section_range"](bundle, "__TEXT_EXEC.__text"))
    stock, slots = stock_table(image, legacy, bundle, kernel_symbols, disassembly, is_code)
    prior_slots = legacy["vtables"][FRAMEBUFFER]["slots"]
    anchor_calls, literals = anchor_callsites(image, prior_slots, bundle, disassembly)
    dims_start, dims_end = dimensions_evidence(image, legacy, disassembly)
    for literal, read in zip(literals[246], (0xb9545902, 0xb9545d02)):
        pc = int(literal["address"], 16)
        require(image.read(pc - 4, "I") == (read,), "Legacy dimension publisher field load mismatch")
        disassembly.add(pc - 4, pc + 8)
    sagit = rechecked["sagit_framebuffer_slots"]
    require({slot: row["source_method"] for slot, row in sagit.items() if row["status"] == "implemented"}
            == SAGIT_ANCHORS, "unexpected implemented Sagit slots")

    disassembly.decode()
    pure = stock["pure_virtual_target"]
    for row in slots:
        slot = row["slot"]
        row["sagit"] = sagit[slot]
        if row["sagit"]["status"] == "unclassified_stub":
            row["sagit"] = {**row["sagit"], "behavior": "panic"}
        row["selectors"] = [sel["selector"] for sel in selectors if slot in sel["proven_slots"]]
        target, end = row["target_va_unslid"], row.pop("disassembly_end_exclusive", None)
        row["disassembly"] = disassembly.window(int(target, 16), int(end, 16)) if end else []
        row.update(base_behavior(row["disassembly"], pure=target == pure))
        row["semantic_evidence"] = {"status": "unknown"} if target != pure else {
            "status": "kernel_symbol", "symbol": PURE_SYMBOL,
        }
        if slot in anchor_calls:
            call = anchor_calls[slot]
            row["other_callsite"] = {"role": call["role"], "callsite": call["callsite"],
                                     "disassembly": disassembly.window(call["start"], call["end"])}
        if slot == 182:
            row["other_callsite"]["selector_scope"] = (
                "Shared guard after the bounds check for selectors 0..86. A nonzero return exits before dispatch."
            )
        if slot in literals:
            row["literal_references"] = literals[slot]
        if slot == 193:
            row["lifecycle_semantic_evidence"] = {
                "status": "literal_log",
                "observation": "The stock stop path logs hdcp_client_will_stop when this call fails.",
            }
    selectors[8]["semantic_evidence"] = {
        "status": "literal_and_instruction_evidence",
        "observation": "The handler stages two 32-bit destinations and copies them to scalar outputs. "
                       "The stock Legacy implementation accesses fields labeled width and height.",
        "literal_references": literals[246],
        "legacy_override_disassembly": disassembly.window(dims_start, dims_end),
        "legacy_publisher_disassembly": [disassembly.window(int(row["address"], 16) - 4,
                                                            int(row["address"], 16) + 8)
                                         for row in literals[246]],
    }
    for body in bodies.values():
        body["instructions"] = disassembly.window(int(body["entry"], 16), int(body["end_exclusive"], 16))
    for selector in selectors:
        for call in selector["provider_vtable_calls"]:
            key = call.get("wrapper_entry", selector["handler_va_unslid"])
            pc = int(call["address"], 16)
            actual = disassembly.instructions[pc]
            require(actual["word"] == call["word"] and actual["asm"].split()[0] in ("br", "blr"),
                    f"LLVM provider branch mismatch at {pc:#x}")
            for load in call["loads"]:
                require(disassembly.instructions[int(load["address"], 16)]["word"] == load["word"],
                        f"provider provenance load mismatch at {load['address']}")
            call["disassembly_key"] = key
    ctor = stock["constructor_vptr_write"]
    ctor["disassembly"] = disassembly.window(int(ctor["materialized_at"], 16), int(ctor["stored_at"], 16) + 4)
    validator = table["kernel_validator"]
    base = int(validator["entry_address"], 16)
    validator["disassembly_windows"] = [disassembly.window(base + start, base + end) for start, end in
                                        ((0x30, 0x58), (0x154, 0x178), (0x1c8, 0x1f4))]
    for name in ("bounds_instructions", "index_instructions"):
        table[name] = [disassembly.instructions[int(row["address"], 16)] for row in table[name]]

    shortlist = candidates(selectors, slots)
    return {
        "schema_version": 1,
        "runtime_verified": False, "device_tested": False, "static_analysis_only": True,
        "kernelcache": rechecked["kernelcache"],
        "selector_reference": {"path": str(SELECTOR_REPORT.relative_to(ROOT)), "sha256": SELECTOR_SHA256},
        "legacy_map": {"path": str(LEGACY_MAP.relative_to(ROOT)), "sha256": sha256(legacy_raw)},
        "sagit_source_inputs": rechecked["sagit_source_inputs"],
        "pointer_layout": encoding,
        "wave3_slide": rechecked["wave3_slide"],
        "dispatch_table": table,
        "stock_base_vtable": stock,
        "selectors": selectors,
        "family_vtable_slots": slots,
        "selector_anchor_cross_checks": rechecked["legacy_cross_check"],
        "function_disassembly": bodies,
        "analysis_scope": {
            "dispatch": rechecked["analysis_scope"],
            "disassembly": "clang -target arm64-apple-macos -c and LLVM objdump -d of .long words. "
                           "Addresses and PC-relative operands are in the original unslid image.",
            "function_disassembly": "Each selector references whole bounded handler and one-hop wrapper "
                                    "snippets. Registers untouched in a snippet may retain incoming values; "
                                    "raw disassembly does not assign C++ parameter types.",
            "slot_selectors": "Selector-specific calls proven in the handler or one-hop wrapper. "
                              "Shared dispatch lifecycle calls are recorded separately at their slots.",
            "stack_only_return": "An observed return with only private stack effects and no explicit "
                                 "return register assignment. The C++ return type is unknown.",
        },
        "candidate_policy": {
            "eligibility": "Proven selector-specific call to a Sagit panic stub, no unresolved transfers, "
                           "up to four scalars and 64 structure bytes in each direction, and a stock "
                           "constant, stack-only or pure-virtual target for every missing slot.",
            "sort_key": ["worst stock class (simple before pure virtual)", "proven slot count",
                         "total structure bytes", "total scalar count", "selector"],
            "pure_virtual_meaning": "A ranked pure-virtual slot needs concrete subclass behavior "
                                    "evidence before an implementation can be chosen.",
            "variable_checks_excluded": [
                {"selector": row["selector"], "proven_slots": row["proven_slots"],
                 "variable_check_fields": row["variable_check_fields"]}
                for row in selectors if row["variable_check_fields"] and row["proven_slots"]
            ],
        },
        "next_implementation_candidates": shortlist,
        "summary": {
            "selector_count": len(selectors),
            "selector_classification_counts": rechecked["summary"]["classification_counts"],
            "unique_non_null_handlers": rechecked["summary"]["unique_non_null_handlers"],
            "variable_check_selectors": [row["selector"] for row in selectors if row["variable_check_fields"]],
            "family_slot_count": len(slots),
            "stock_base_classification_counts": dict(Counter(row["classification"] for row in slots)),
            "distinct_family_slots_hit": sum(bool(row["selectors"]) for row in slots),
            "sagit_slot_status_counts": dict(Counter(row["sagit"]["status"] for row in slots)),
            "sagit_implemented_slots_hit": rechecked["summary"]["sagit_implemented_slots_hit"],
            "next_implementation_candidate_count": len(shortlist),
        },
    }


def main():
    try:
        report = generate()
        payload = REFERENCE["report_bytes"](report)
        OUTPUT.write_bytes(payload)
    except subprocess.CalledProcessError as error:
        print(f"LLVM verification failed ({error.returncode}): {error.stderr}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as error:
        print(f"Framebuffer slot signature audit failed: {error}", file=sys.stderr)
        return 1
    summary = report["summary"]
    print(f"{summary['selector_count']} selectors, {summary['family_slot_count']} family slots, "
          f"{summary['next_implementation_candidate_count']} candidates, SHA-256 {sha256(payload)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
