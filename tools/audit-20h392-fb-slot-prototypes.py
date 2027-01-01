#!/usr/bin/env python3
"""Recover bounded callsite observations from the pinned 20H392 framebuffer audit."""

import argparse
from collections import Counter, defaultdict, deque
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
KERNEL = ROOT.parent / "artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed"
SIGNATURES = ROOT / "reports/m8-pre-20h392-fb-slot-signatures.json"
OUTPUT = ROOT / "reports/m8-pre-20h392-fb-slot-prototypes.json"
KERNEL_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
SIGNATURES_SHA256 = "ce597dad5112cb6c1ec47fd7dc5263c9cb67e76b4f50e5dcb644631cf6621d14"
WARNING = "IOMFB: WARNING: reserved user client function called\n"
RESERVED_LOG = "0xfffffff005c0f2d0"
RESERVED_DIRECT = "0xfffffff005c0f208"
IOLOG = "_IOLog"
ENTITLEMENT = "__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"
REG = re.compile(r"([wx])(\d+)")
REG_USE = re.compile(r"(?<![\w#])([wx])(\d+)\b")
MOVE = re.compile(r"mov ([wx]\d+), (#[^ ]+|[wx]\d+|[wx]zr|sp)")
KEEP = re.compile(r"movk ([wx]\d+), #([^,]+)(?:, lsl #(\d+))?")
STORES = frozenset(("stp", "str", "strb", "stur", "sturb"))
LOADS = frozenset(("ldr", "ldrb", "ldur", "ldurb"))
WRITES = LOADS | frozenset(("add", "adrp", "and", "cset", "lsl", "mov", "movk",
                            "mul", "orr", "sub", "subs", "sxtw", "udiv"))
WIDTH = {"w": "w32", "x": "x64"}
IGNORED = "ignored_or_overwritten"
UNKNOWN = "unknown"
FORWARDED = "forwarded_unchanged"


def reg_number(operand):
    if operand == "sp":
        return 31
    match = REG.fullmatch(operand)
    return int(match[2]) if match else None


def effects(asm):
    """Return explicit integer destinations and the text containing source operands."""
    op, _, args = asm.partition(" ")
    if op in WRITES:
        destination, _, sources = args.partition(", ")
        # MOVK is read-modify-write.
        return (destination,), args if op == "movk" else sources
    if op == "ldp":
        a, b, sources = args.split(", ", 2)
        return (a, b), sources
    if op in STORES or op in ("tbz", "tbnz", "cbz", "cbnz"):
        return (), args
    if op in ("b", "bl", "blr", "ret", "br", "brk") or op.startswith("b."):
        return (), ""
    raise ValueError(f"unmodeled ARM64 register effects: {asm}")


class Body:
    def __init__(self, entry, rows, branch):
        self.entry = int(entry, 16)
        self.rows = {int(row["address"], 16): row for row in rows}
        self.branches = {pc: branch(pc, int(row["word"], 16)) for pc, row in self.rows.items()}
        self.starts = {self.entry}
        for pc, (kind, target) in self.branches.items():
            if kind:
                self.starts.add(pc + 4)
            if kind in ("b", "conditional") and target in self.rows:
                self.starts.add(target)

    def successors(self, pc):
        kind, target = self.branches[pc]
        if kind in ("ret", "br", "brk"):
            return ()
        if kind == "b":
            return (target,)
        if kind == "conditional":
            return (pc + 4, target)
        return (pc + 4,)

    def block(self, pc):
        return range(max(start for start in self.starts if start <= pc), pc, 4)

    def at(self, *addresses):
        return [self.rows[pc] for pc in addresses]

    def matching(self, start, *assembly):
        rows = [self.rows.get(start + i * 4) for i in range(len(assembly))]
        if any(row is None or row["asm"] != asm for row, asm in zip(rows, assembly)):
            raise ValueError(f"unexpected gate or reserved instruction sequence at {start:#x}")
        return rows


def verified_bodies(prior, image, text, segment, sig):
    dis = sig["Disassembly"](image)
    keys = sorted({key for selector in prior["selectors"] for key in selector["disassembly_keys"]})
    for key in keys:
        body = prior["function_disassembly"][key]
        start, end = int(key, 16), int(body["end_exclusive"], 16)
        if not (body["entry"] == key and text[0] <= start < end <= text[1]
                and segment["vmaddr"] <= start < end <= segment["vmaddr"] + segment["filesize"]
                and (start | end) & 3 == 0):
            raise ValueError(f"invalid executable window {key}")
        dis.add(start, end)
    dis.decode()
    bodies = {}
    for key in keys:
        body = prior["function_disassembly"][key]
        rows = dis.window(int(key, 16), int(body["end_exclusive"], 16))
        if rows != body["instructions"]:
            raise ValueError(f"pinned instruction rows differ from exact-byte LLVM decode at {key}")
        bodies[key] = Body(key, rows, sig["branch"])
    return bodies


def literal_references(body, image, sections, adrp_page):
    pages = {}
    literals = []
    for pc, row in body.rows.items():
        if pc in body.starts:
            pages.clear()
        word = int(row["word"], 16)
        rn, rd = (word >> 5) & 31, word & 31
        if word & 0xff800000 == 0x91000000 and rd != 31 and rn in pages:
            page_pc, page = pages[rn]
            offset = ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)
            va = page + offset
            for start, end in sections:
                if not start <= va < end:
                    continue
                raw = image.cstring(va, (start, end))
                if raw and all(32 <= ord(c) < 127 or c in "\t\n\r" for c in raw):
                    literals.append({
                        "function_entry": hex(body.entry), "string_address": hex(va),
                        "file_offset": image.offset(va, len(raw) + 1), "string": raw,
                        "instructions": body.at(page_pc, pc),
                    })
                break
        destinations, _ = effects(row["asm"])
        for dest in destinations:
            pages.pop(reg_number(dest), None)
        if word & 0x9f000000 == 0x90000000 and rd != 31:
            pages[rd] = (pc, adrp_page(pc, word))
    return literals


def origin_states(body, starts_with_this, reference):
    """Reuse the selector audit's CFG and private spill model with field origins."""
    effect, Value = reference["word_effect"], reference["Value"]
    initial = {31: Value("stack")}
    if starts_with_this:
        initial[0] = reference["THIS"]
    before = {body.entry: initial}
    pending = deque([body.entry])
    while pending:
        pc = pending.popleft()
        row = body.rows[pc]
        word = int(row["word"], 16)
        kind, _ = body.branches[pc]
        state = before[pc]
        after = state.copy()
        effect(after, pc, word, kind)
        destinations, sources = effects(row["asm"])
        if destinations:
            dest = reg_number(destinations[0])
            op = row["asm"].split(" ", 1)[0]
            rn = (word >> 5) & 31
            base = state.get(rn)
            if dest is not None and base and base.kind in ("userclient", "userclient_address"):
                if op in LOADS and "[" in sources and dest not in after:
                    after[dest] = Value("userclient_field")
                if op == "add" and destinations[0].startswith("x"):
                    after[dest] = Value("userclient_address")
        for target in body.successors(pc):
            if target not in body.rows:
                continue
            old = before.get(target)
            joined = after if old is None else {reg: v for reg, v in old.items() if after.get(reg) == v}
            if old != joined:
                before[target] = joined
                pending.append(target)
    return before


def argument_setup(body, block, origins):
    assigned = {}
    for pc in block:
        row = body.rows[pc]
        asm = row["asm"]
        destinations, _ = effects(asm)
        for dest in destinations:
            reg = reg_number(dest)
            if reg is None or reg > 30:
                continue
            width = WIDTH[dest[0]]
            arg = {"width": width, "register_width": width, "instruction": row}
            if move := MOVE.fullmatch(asm):
                src = move[2]
                previous = assigned.get(reg_number(src))
                if src.startswith("#") or src in ("wzr", "xzr"):
                    arg["immediate"] = int(src[1:], 0) if src.startswith("#") else 0
                    arg["immediate_instructions"] = [row]
                elif previous:
                    arg["source_register_width"] = previous["register_width"]
                    arg["source_instruction"] = previous["instruction"]
                    if "immediate" in previous:
                        arg["immediate"] = previous["immediate"]
                        arg["immediate_instructions"] = previous["immediate_instructions"] + [row]
            elif keep := KEEP.fullmatch(asm):
                previous = assigned.get(reg)
                immediate = int(keep[2], 0)
                if previous and "immediate" in previous:
                    shift = int(keep[3] or "0")
                    arg["immediate"] = (previous["immediate"] & ~(65535 << shift)) | (immediate << shift)
                    arg["immediate_instructions"] = previous["immediate_instructions"] + [row]
            if "immediate" in arg:
                bits = 32 if dest[0] == "w" else 64
                arg["immediate"] &= (1 << bits) - 1
                arg["width"] = "immediate"
            else:
                value = origins.get(pc + 4, {}).get(reg)
                if value and width == "x64" and value.kind == "stack":
                    arg["width"] = "stack_ptr"
                elif value and value.kind in ("userclient", "userclient_address", "userclient_field"):
                    arg["width"] = "this_or_uc_field"
            assigned[reg] = arg
    return {f"x{reg}": assigned[reg] for reg in range(1, 8) if reg in assigned}


def return_paths(body, start):
    """Find the first explicit use (or discard) of x0 on each bounded path."""
    outcomes = set()
    transfers = set()
    visited = set()
    pending = [(start, ((0, None),))]
    while pending:
        pc, aliases = pending.pop()
        if (pc, aliases) in visited:
            continue
        visited.add((pc, aliases))
        if pc not in body.rows:
            outcomes.add((UNKNOWN, None, None))
            continue
        live = dict(aliases)
        asm = body.rows[pc]["asm"]
        op = asm.split(" ", 1)[0]
        dests, sources = effects(asm)
        operands = sources.split(", ")
        src = REG.fullmatch(operands[0])
        first = reg_number(operands[0])
        read = {int(match[2]) for match in REG_USE.finditer(sources)} & live.keys()
        classification, width = None, None
        if op == "ret":
            classification, width = (FORWARDED, live[0]) if 0 in live else (IGNORED, None)
            if width:
                classification = f"stored_or_returned_{width}"
        elif op in ("bl", "blr", "br", "brk"):
            classification = UNKNOWN
        elif op in STORES:
            data = operands[:2] if op == "stp" else operands[:1]
            widths = {live[reg_number(reg)] or WIDTH[reg[0]] for reg in data
                      if reg_number(reg) in read}
            if widths:
                width = "w32" if op in ("strb", "sturb") else min(widths)
                classification = f"stored_or_returned_{width}"
            elif read:
                classification = UNKNOWN
        elif op in ("tbz", "tbnz") and first in read and operands[1] == "#0x0":
            classification, width = "tested_bool_tbz_tbnz", "bit0"
        elif first in read and (op in ("cbz", "cbnz") or op == "subs" and operands[1] == "#0x0"):
            classification, width = "compared_zero", live[first] or WIDTH[src[1]]
        elif read and op not in ("mov", "sxtw"):
            classification = UNKNOWN
        if classification:
            outcomes.add((classification, width, pc))
            continue
        for dest in dests:
            live.pop(reg_number(dest), None)
        if first in read and op in ("mov", "sxtw"):
            transfers.add(pc)
            source_width = dict(aliases)[first]
            if src[1] == "w" or dests[0].startswith("w"):
                source_width = "w32"
            live[reg_number(dests[0])] = source_width
        if not live:
            outcomes.add((IGNORED, None, pc))
        else:
            pending.extend((target, tuple(sorted(live.items()))) for target in body.successors(pc))
    return outcomes, transfers


def result_evidence(body, start):
    outcomes, transfers = return_paths(body, start)
    kinds = {(mode, width) for mode, width, _ in outcomes}
    mode, width = next(iter(kinds)) if len(kinds) == 1 else (UNKNOWN, None)
    evidence = body.at(*sorted(transfers | {pc for _, _, pc in outcomes if pc is not None}))
    return mode, width, evidence


def observed_pattern(slot, args, result, width):
    last = max((int(reg[1:]) for reg in args), default=0)
    widths = [args.get(f"x{i}", {}).get("register_width", UNKNOWN) for i in range(1, last + 1)]
    result_width = width or ("unused" if result == IGNORED else UNKNOWN)
    return f"slot{slot}({', '.join(widths)}) -> {result_width}"


def callsite(call, selector, bodies, origins):
    key = call["disassembly_key"]
    body = bodies[key]
    pc = int(call["address"], 16)
    instruction = body.rows[pc]
    if instruction["word"] != call["word"] or instruction["word"] != "d63f0100":
        raise ValueError(f"provider call is not the pinned BLR X8 at {pc:#x}")
    for load in call["loads"]:
        if body.rows[int(load["address"], 16)]["word"] != load["word"]:
            raise ValueError(f"provider load mismatch at {load['address']}")
    if int(call["loads"][-1]["word"], 16) != 0xf9400108 | (call["slot"] << 10):
        raise ValueError(f"provider slot load mismatch at {pc:#x}")

    edge = call.get("handler_bl")
    if edge:
        parent = bodies[selector["handler_va_unslid"]]
        bl_pc = int(edge["address"], 16)
        if parent.rows[bl_pc]["word"] != edge["word"] or parent.branches[bl_pc] != ("bl", body.entry):
            raise ValueError(f"wrapper link does not match kernelcache at {bl_pc:#x}")
    block = body.block(pc)
    args = argument_setup(body, block, origins[key])
    mode, width, use = result_evidence(body, pc + 4)
    evidence = {
        "selector": selector["selector"], "function_entry": key, "call": instruction,
        "block_start": hex(block.start), "arguments": args, "return_use": mode,
        "return_width": width, "return_evidence": use, "derived_from_callsite_only": True,
        "post_call_instruction": body.rows.get(pc + 4),
    }
    if mode == FORWARDED:
        evidence["return_use"] = UNKNOWN
        evidence["forwarded_unchanged"] = True
        if edge:
            mode, width, use = result_evidence(parent, bl_pc + 4)
            evidence["forwarded_to_handler"] = {
                "call": parent.rows[bl_pc], "return_use": UNKNOWN if mode == FORWARDED else mode,
                "return_width": width, "return_evidence": use,
            }
            evidence.update(return_use=UNKNOWN if mode == FORWARDED else mode, return_width=width)
    evidence["observed_abi_pattern"] = observed_pattern(
        call["slot"], args, evidence["return_use"], evidence["return_width"],
    )
    return evidence


def imported_symbol(image, layout, stub, symbols, section_range, name):
    slot, target = image.stub(stub, section_range(layout, "__TEXT_EXEC.__stubs"),
                              section_range(layout, "__DATA_CONST.__got"))
    if symbols.get(name) != target:
        raise ValueError(f"import stub {stub:#x} does not resolve to {name}")
    return {"stub": hex(stub), "got_entry": hex(slot), "target": hex(target), "symbol": name}


def reserved_handlers(bodies, literals, log_import):
    results = {}
    for key in (RESERVED_LOG, RESERVED_DIRECT):
        body = bodies[key]
        logged = key == RESERVED_LOG
        begin = 0xfffffff005c0f2f4 if logged else 0xfffffff005c0f218
        if logged:
            ref, = literals[key]
            if ref["string"] != WARNING or ref["instructions"] != body.at(begin - 12, begin - 8):
                raise ValueError("reserved warning is not the literal passed directly to IOLog")
            body.matching(begin - 12, "adrp x0, 0xfffffff004f58000", "add x0, x0, #0x71f",
                          f"bl {log_import['stub']}")
            head = ("sub sp, sp, #0x30", "stp x29, x30, [sp, #0x20]", "add x29, sp, #0x20",
                    "stur x0, [x29, #-0x8]", "str x1, [sp, #0x10]", "str x2, [sp, #0x8]")
            tail = ("ldp x29, x30, [sp, #0x20]", "add sp, sp, #0x30")
        else:
            head = ("sub sp, sp, #0x20", "str x0, [sp, #0x18]", "str x1, [sp, #0x10]",
                    "str x2, [sp, #0x8]")
            tail = ("add sp, sp, #0x20",)
        body.matching(body.entry, *head)
        rows = body.matching(begin, "mov w0, #0x2c7", "movk w0, #0xe000, lsl #16", *tail, "ret")
        lo, hi = (int(row["word"], 16) for row in rows[:2])
        if rows[-1] != body.rows[max(body.rows)]:
            raise ValueError(f"unexpected instructions after reserved return at {key}")
        result = {"return_u32": hex(((hi >> 5) & 0xffff) << 16 | ((lo >> 5) & 0xffff)),
                  "return_evidence": rows, "behavior": "log_then_return" if logged else "direct_return"}
        if logged:
            result.update(log_import=log_import, log_call=body.rows[begin - 4], warning_reference=ref)
        results[key] = result
    return results


def entitlement_gates(selector, references, bodies, entitlement_import):
    gates = []
    for ref in references:
        if not re.fullmatch(r"com\.apple\.(?:private|security|developer)\.[A-Za-z0-9_.-]+", ref["string"]):
            continue
        key = ref["function_entry"]
        body = bodies[key]
        add_pc = int(ref["instructions"][-1]["address"], 16)
        if key == "0xfffffff005c0ba34":
            # Here the literal is stored in a local before being loaded into x1.
            transfer = body.matching(add_pc + 4, "stur x9, [x29, #-0x30]", "str x8, [sp, #0x38]",
                                     "ldur x0, [x29, #-0x10]", "ldur x1, [x29, #-0x30]",
                                     f"bl {entitlement_import['stub']}")
            callback_pc = 0xfffffff005c0ddf8
            helper_key = key
        else:
            # This handler passes its literal in x0 to the shared helper.
            helper_key = "0xfffffff005c0b99c"
            callback_pc = add_pc + 4
            if not ref["instructions"][-1]["asm"].startswith("add x0, "):
                raise ValueError(f"entitlement literal does not reach helper x0 at {add_pc:#x}")
            transfer = body.matching(callback_pc, f"bl {helper_key}")
            helper = bodies[helper_key]
            transfer += helper.matching(0xfffffff005c0b9a8, "stur x0, [x29, #-0x8]",
                                        "str x1, [sp, #0x10]")
            transfer += helper.matching(
                0xfffffff005c0b9c4, "ldr x0, [sp, #0x10]", "ldur x1, [x29, #-0x8]",
                f"bl {entitlement_import['stub']}",
            )
        handler = bodies[selector["handler_va_unslid"]]
        gate = handler.rows[callback_pc + 4]
        if (handler.branches[callback_pc] != ("bl", int(helper_key, 16))
                or not gate["asm"].startswith("tbnz w0, #0x0, ")):
            raise ValueError(f"unrecognized entitlement return check for selector {selector['selector']}")
        gates.append({"entitlement": ref["string"], "literal_reference": ref["string_address"],
                      "entitlement_import": entitlement_import, "argument_transfer": transfer,
                      "helper_call": handler.rows[callback_pc], "helper_result_test": gate,
                      "helper_result_scope": "combined_check" if helper_key == key else "entitlement_helper"})
    return gates


def client_type_gate(selector, references, bodies):
    if selector["selector"] != 78:
        return []
    helper = bodies["0xfffffff005c0ba34"]
    handler = bodies[selector["handler_va_unslid"]]
    refs = {int(ref["instructions"][0]["address"], 16): ref for ref in references}
    anchor = refs[0xfffffff005c0bbf4]
    if "client type: %d" not in anchor["string"]:
        raise ValueError("client type diagnostic not present")
    source = handler.matching(0xfffffff005c0dd6c, "stur x0, [x29, #-0x10]")
    source += handler.matching(0xfffffff005c0dde8, "ldur x8, [x29, #-0x10]", "ldr w2, [x8, #0x104]",
                              "ldur x8, [x29, #-0x10]", "ldr w3, [x8, #0x108]",
                              "bl 0xfffffff005c0ba34", "tbnz w0, #0x0, 0xfffffff005c0de14")
    spill = helper.matching(0xfffffff005c0ba44, "stur w1, [x29, #-0x14]", "stur w2, [x29, #-0x18]",
                            "stur w3, [x29, #-0x1c]")
    comparisons = [
        helper.matching(pc, "ldur w8, [x29, #-0x18]", f"subs w8, w8, #0x{value:x}",
                        "cset w8, ne", f"tbnz w8, #0x0, {target}")
        for pc, value, target in (
            (0xfffffff005c0ba88, 1, "0xfffffff005c0bb2c"),
            (0xfffffff005c0bb2c, 2, "0xfffffff005c0bb4c"),
        )
    ]
    # Verify the second variadic operand in the diagnostic that labels the field.
    diagnostic = helper.matching(
        0xfffffff005c0bbc0, "ldur w8, [x29, #-0x14]", "mov x11, x8", "ldur w8, [x29, #-0x18]",
        "mov x10, x8", "ldur w9, [x29, #-0x1c]", "mov x8, x9", "mov x9, sp",
        "adrp x12, 0xfffffff004f58000", "add x12, x12, #0x359",
        "str x12, [x9]", "str x11, [x9, #0x8]", "str x10, [x9, #0x10]",
        "str x8, [x9, #0x18]", "adrp x0, 0xfffffff004f58000", "add x0, x0, #0x391",
        "bl 0xfffffff005c34cec",
    )
    return [{"function_entry": hex(helper.entry), "field_offset": "0x104",
             "literal_anchor": anchor["string_address"], "field_transfer": source + spill,
             "diagnostic_argument_evidence": diagnostic,
             "observed_comparisons": [{"immediate": i, "instructions": rows}
                                      for i, rows in enumerate(comparisons, 1)]}]


def generate(kernelcache=KERNEL, signatures=SIGNATURES):
    sig = runpy.run_path(str(TOOLS / "audit-20h392-fb-slot-signatures.py"))
    raw = sig["pinned_bytes"](kernelcache, KERNEL_SHA256)
    prior = json.loads(sig["pinned_bytes"](signatures, SIGNATURES_SHA256))
    abi, reference = sig["ABI"], sig["REFERENCE"]
    macho = runpy.run_path(str(TOOLS / "audit-20h392-hid-abi.py"))
    symtab = runpy.run_path(str(TOOLS / "recover-20h392-hid-device-abi.py"))["_symbols"]
    image = abi["Image"](raw, macho)
    layout, segments = abi["bundle_layout"](image)
    section_range = abi["section_range"]
    text = section_range(layout, "__TEXT_EXEC.__text")
    executable, = [segment for segment in image.segments if segment["initprot"] & 4
                   and segment["vmaddr"] <= text[0] < text[1]
                   <= segment["vmaddr"] + min(segment["filesize"], segment["vmsize"])]
    bodies = verified_bodies(prior, image, text, executable, sig)
    string_sections = sorted({
        (section["vmaddr"], section["vmaddr"] + section["size"])
        for segment in [*segments, *image.segments] for section in segment["sections"]
        if section["flags"] & 255 == 2 and section["size"]
    })
    literals = {key: literal_references(body, image, string_sections, abi["adrp_page"])
                for key, body in bodies.items()}
    symbols = {name: address for name, kind, _, address in symtab(raw, image.symtab)
               if kind & 0xee == 0x0e and name in (IOLOG, ENTITLEMENT)}
    log_import = imported_symbol(image, layout, 0xfffffff005c34cec, symbols, section_range, IOLOG)
    entitlement_import = imported_symbol(image, layout, 0xfffffff005c34e3c, symbols,
                                         section_range, ENTITLEMENT)
    reserved = reserved_handlers(bodies, literals, log_import)
    if [row["selector"] for row in prior["selectors"]] != list(range(87)):
        raise ValueError("expected exactly selectors 0 through 86")
    table = int(prior["dispatch_table"]["address"], 16)
    descriptor_size = prior["dispatch_table"]["descriptor_size"]
    roots = {row["handler_va_unslid"] for row in prior["selectors"]}
    roots.update(edge["target"] for row in prior["selectors"] for edge in row["direct_bl_calls"]
                 if "wrapper_scan" in edge and edge["x0_is_userclient"])
    call_bodies = {call["disassembly_key"] for row in prior["selectors"]
                   for call in row["provider_vtable_calls"]}
    origins = {key: origin_states(bodies[key], key in roots, reference) for key in sorted(call_bodies)}

    selectors, by_slot = [], defaultdict(list)
    for row in prior["selectors"]:
        index, key = row["selector"], row["handler_va_unslid"]
        desc = sig["read_bytes"](image, table + index * descriptor_size, descriptor_size)
        handler, = struct.unpack_from("<Q", desc)
        if desc.hex() != row["raw_descriptor_hex"] or (hex(handler) if handler else None) != key:
            raise ValueError(f"dispatch descriptor mismatch for selector {index}")
        refs = [ref for entry in row["disassembly_keys"] for ref in literals[entry]]
        gates = entitlement_gates(row, refs, bodies, entitlement_import)
        provenance = "signature_only"
        if key is None:
            provenance = "null_handler"
        elif key in reserved:
            provenance = "reserved_unsupported"
        elif refs:
            provenance = "literal_string_evidenced"
        calls = row["provider_vtable_calls"]
        slots = sorted({c["slot"] for c in calls})
        if slots != row["proven_slots"]:
            raise ValueError(f"provider slot count mismatch for selector {index}")
        result = {
            "selector": index, "handler_va_unslid": key, "provenance": provenance,
            "scanned_functions": row["disassembly_keys"], "proven_slots": slots,
            "literal_strings": sorted({ref["string"] for ref in refs}), "literal_references": refs,
            "entitlement_strings": sorted({gate["entitlement"] for gate in gates}),
            "entitlement_gates": gates, "client_type_gates": client_type_gate(row, refs, bodies),
        }
        if key in reserved:
            result["reserved_handler"] = key
        selectors.append(result)
        for call in calls:
            by_slot[call["slot"]].append(callsite(call, row, bodies, origins))

    slots = []
    for slot, calls in sorted(by_slot.items()):
        hits = sorted({call["selector"] for call in calls})
        patterns = sorted({call["observed_abi_pattern"] for call in calls})
        slots.append({
            "slot": slot, "selectors": hits, "callsites": calls,
            "literal_string_anchors": [{"selector": i, "strings": selectors[i]["literal_strings"]}
                                       for i in hits if selectors[i]["literal_strings"]],
            "observed_abi_pattern": " | ".join(patterns), "derived_from_callsite_only": True,
        })
    call_count = sum(len(row["callsites"]) for row in slots)
    log_count = sum(row["handler_va_unslid"] == RESERVED_LOG for row in selectors)
    if (len(slots), call_count, log_count) != (66, 70, 14):
        raise ValueError(f"unexpected pinned coverage: {len(slots)} slots, {call_count} calls, {log_count} log handlers")
    return {
        "schema_version": 1, "static_analysis_only": True, "runtime_verified": False,
        "device_tested": False, "kernelcache": {"build": "20H392", "sha256": KERNEL_SHA256},
        "slot_signatures": {"path": str(SIGNATURES.relative_to(ROOT)), "sha256": SIGNATURES_SHA256},
        "analysis_scope": {
            "instructions": "Wave 25 handler and wrapper extents, decoded and checked against the kernelcache",
            "literals": "NUL-terminated printable ASCII (including whitespace) in Mach-O C-string sections",
            "arguments": "Last explicit writes within the call block after the most recent call or branch. "
                         "Writes can be scratch values. Unassigned registers and source arity are undetermined. "
                         "Patterns use the destination register widths; implicit x0 is omitted.",
            "returns": "First observed use on bounded successor paths, including the pinned calling handler "
                       "for a wrapper that forwards x0 unchanged. Bare RET and unobserved widths are unknown. "
                       "A bit-zero test records bit0 without inferring the result type.",
            "gates": "Evidence in the pinned handler and wrapper extents. Empty lists indicate no recovered "
                     "gate evidence in scope.",
        },
        "selectors": selectors, "provider_slots": slots, "reserved_handlers": reserved,
        "summary": {
            "selector_count": len(selectors), "provider_slot_count": len(slots), "callsite_count": call_count,
            "selector_provenance_counts": dict(Counter(row["provenance"] for row in selectors)),
            "literal_reference_count": sum(len(row["literal_references"]) for row in selectors),
            "entitlement_selector_count": sum(bool(row["entitlement_strings"]) for row in selectors),
            "client_type_gate_selector_count": sum(bool(row["client_type_gates"]) for row in selectors),
            "return_use_counts": dict(Counter(call["return_use"] for calls in by_slot.values() for call in calls)),
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", type=Path, default=KERNEL)
    parser.add_argument("--signatures", type=Path, default=SIGNATURES)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    try:
        report = generate(args.kernelcache, args.signatures)
        payload = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("ascii")
        args.output.write_bytes(payload)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"20H392 framebuffer slot prototypes: {exc}", file=sys.stderr)
        return 1
    print(f"{args.output}: {json.dumps(report['summary'], sort_keys=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
