#!/usr/bin/env python3
"""Audit the pinned 20H392 IOMobileFramebufferUserClient dispatch table offline."""

from bisect import bisect_right
from collections import Counter, deque
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
ABI = runpy.run_path(str(ROOT / "tools/extract-20h392-legacy-display-abi.py"))
require = ABI["require"]
sign_extend = ABI["sign_extend"]
STOCK = ABI["STOCK"]
REFERENCE = ROOT / "reports/m8-pre-20h392-legacy-vtable-map.json"
REPORT = ROOT / "reports/m8-pre-20h392-fb-selectors.json"
SOURCE = ROOT / "drivers/SagitNativeMobileDisplay.cpp"
HEADER = ROOT / "drivers/OriginalMobileFramebufferABI_20H392.h"
TABLE = 0xfffffff006decf58
BOUNDS_PC = 0xfffffff005c0d2f4
TABLE_PC = 0xfffffff005c0d47c
SLIDE = -0x1000000
PROVIDER_OFFSET = 0xd8
DESCRIPTOR = struct.Struct("<Q4I")
FIELDS = ("scalar_input_count", "structure_input_size",
          "scalar_output_count", "structure_output_size")
FRAMEBUFFER = "IOMobileFramebuffer"
ANCHORS = {6: 176, 8: 246, 72: 208, 74: 212}


class Value(NamedTuple):
    kind: str
    number: int = 0
    loads: tuple = ()


THIS = Value("userclient")
SP, FP = 31, 29


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def report_bytes(report):
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()


def read_bytes(image, address, size):
    offset = image.offset(address, size)
    return image.data[offset:offset + size]


def instruction(pc, word):
    return {"address": hex(pc), "word": f"{word:08x}"}


def branch(pc, word):
    if word >> 26 == 0b100101:
        return "bl", ABI["bl"](pc, word)
    if word >> 26 == 0b000101:
        return "b", pc + 4 * sign_extend(word & 0x3ffffff, 26)
    if word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
        return "conditional", pc + 4 * sign_extend((word >> 5) & 0x7ffff, 19)
    if word & 0x7e000000 == 0x36000000:
        return "conditional", pc + 4 * sign_extend((word >> 5) & 0x3fff, 14)
    kind = {0xd61f0000: "br", 0xd63f0000: "blr", 0xd65f0000: "ret"}.get(word & 0xfffffc1f)
    if kind:
        return kind, (word >> 5) & 31
    if word & 0xffe0001f == 0xd4200000:
        return "brk", None
    return None, None


def memory_operand(word):
    """Return (load opcode, base, offset, bytes, vector) for simple accesses."""
    form = word & 0x3b000000
    vector = bool(word & (1 << 26))
    opcode = (word >> 22) & 3
    width = 16 if vector and opcode & 2 else 1 << (word >> 30)
    if form == 0x39000000:
        offset = ((word >> 10) & 0xfff) * width
    elif word & 0x3b200c00 == 0x38000000:
        offset = sign_extend((word >> 12) & 0x1ff, 9)
    else:
        return None
    return opcode, (word >> 5) & 31, offset, width, vector


def word_effect(state, pc, word, kind):
    """Track the compiler's register copies and private frame spills."""
    rd, rn = word & 31, (word >> 5) & 31
    if kind in ("bl", "blr"):
        # AAPCS64 caller-saved registers, including the link register.
        for register in (*range(19), 30):
            state.pop(register, None)
        return
    if kind:
        return
    if word == 0xd503201f:  # NOP.
        return
    if word & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd, Xm (ORR with XZR).
        source = (word >> 16) & 31
        value = state.get(source) if source != 31 else None
    elif word & 0xff800000 in (0x91000000, 0xd1000000):
        imm = ((word >> 10) & 0xfff) << (12 if word & (1 << 22) else 0)
        base = state.get(rn)
        delta = -imm if word & (1 << 30) else imm
        value = Value("stack", base.number + delta) if base and base.kind == "stack" else None
        if rd == SP:
            if value is None:
                state.pop(SP, None)
            else:
                state[SP] = value
            return
    elif access := memory_operand(word):
        opcode, rn, offset, width, vector = access
        base = state.get(rn)
        stack = base.number + offset if base and base.kind == "stack" else None
        load = opcode & 1 if vector else opcode
        if load:
            if vector:
                return
            value = None
            if opcode == 1 and width == 8 and base:
                if stack is not None:
                    value = state.get(("spill", stack))
                elif base.kind == "userclient" and offset == PROVIDER_OFFSET:
                    value = Value("provider", loads=(pc,))
                elif base.kind == "provider" and offset == 0:
                    value = Value("vptr", loads=(*base.loads, pc))
                elif base.kind == "vptr":
                    value = Value("slot", offset // 8, (*base.loads, pc))
        else:
            if stack is not None:
                forget_spills(state, stack, width)
                if not vector and width == 8 and rd != 31 and rd in state:
                    state["spill", stack] = state[rd]
            return
    elif word & 0x3f200c00 == 0x38200800:  # Integer load/store with a register offset.
        if word & 0x00c00000:
            value = None
        else:
            base = state.get(rn)
            if base and base.kind == "stack":
                for key in [key for key in state if isinstance(key, tuple)]:
                    del state[key]
            return
    elif word & 0xff800000 == 0xa9000000:  # STP/LDP Xt, Xt2, [Xn|SP, #imm].
        if word & (1 << 22):
            second = (word >> 10) & 31
            if second != 31:
                state.pop(second, None)
            value = None
        else:
            base = state.get(rn)
            if base and base.kind == "stack":
                forget_spills(state, base.number + 8 * sign_extend((word >> 15) & 127, 7), 16)
            return
    elif word & 0x1c000000 == 0x10000000 or word & 0x0e000000 == 0x0a000000:
        # Integer data processing instructions here write Rd (or discard to ZR).
        value = None
    else:
        # Unknown value effects cannot be used as part of a proof.
        state.clear()
        return
    if rd != 31:
        if value is None:
            state.pop(rd, None)
        else:
            state[rd] = value


def forget_spills(state, offset, width):
    for key in list(state):
        if isinstance(key, tuple) and key[1] < offset + width and offset < key[1] + 8:
            del state[key]


class Text:
    def __init__(self, image, bounds):
        self.start, self.end = bounds
        self.code = read_bytes(image, self.start, self.end - self.start)

    def contains(self, address):
        return self.start <= address < self.end and address % 4 == 0

    def word(self, address):
        return struct.unpack_from("<I", self.code, address - self.start)[0]

    def scan(self, entry, entries, *, x0_is_userclient=True):
        require(self.contains(entry), f"function {entry:#x} outside bundle __text")
        limit = entries[bisect_right(entries, entry)]
        words = {}
        stop = "next_known_entry" if limit < self.end else "end_of_text"
        # Stock kext LC_FUNCTION_STARTS is empty. Calls into another known
        # entry or words beyond the first RET are outside this scan.
        for pc in range(entry, limit, 4):
            words[pc] = self.word(pc)
            if branch(pc, words[pc])[0] == "ret":
                stop = "first_ret"
                break

        # Meet at control-flow joins so a load on a different path cannot
        # supply the receiver or target for a callsite.
        initial = {SP: Value("stack")}
        if x0_is_userclient:
            initial[0] = THIS
        states = {entry: initial}
        todo = deque([entry])
        while todo:
            pc = todo.popleft()
            word = words[pc]
            kind, target = branch(pc, word)
            after = states[pc].copy()
            word_effect(after, pc, word, kind)
            successors = (target,) if kind == "b" else (pc + 4,)
            if kind == "conditional":
                successors += (target,)
            if kind in ("br", "ret", "brk"):
                continue
            for dest in successors:
                if dest not in words:
                    continue
                before = states.get(dest)
                merged = after if before is None else {
                    key: value for key, value in before.items() if after.get(key) == value
                }
                if merged != before:
                    states[dest] = merged
                    todo.append(dest)

        direct, virtual, unresolved = [], [], []
        for pc in sorted(states):
            word = words[pc]
            state = states[pc]
            kind, target = branch(pc, word)
            edge = instruction(pc, word)
            if kind == "bl":
                receiver = state.get(0)
                direct.append({**edge, "target": hex(target), "x0_is_userclient": receiver == THIS,
                               "x0_is_provider": receiver is not None and receiver.kind == "provider"})
            elif kind in ("blr", "br"):
                callee, receiver = state.get(target), state.get(0)
                if (callee and callee.kind == "slot" and receiver and receiver.kind == "provider"
                        and receiver.loads == callee.loads[:1]):
                    virtual.append({**edge, "slot": callee.number, "vptr_byte_offset": callee.number * 8,
                                    "loads": [instruction(load, words[load]) for load in callee.loads]})
                else:
                    unresolved.append({**edge, "kind": kind})
            elif kind in ("b", "conditional") and target not in words:
                unresolved.append({**edge, "kind": kind, "target": hex(target)})
        if stop != "first_ret":
            unresolved.append({"kind": "scan_boundary", "address": hex(max(words) + 4)})
        return {
            "entry": hex(entry), "end_exclusive": hex(max(words) + 4), "stop_reason": stop,
            "direct_bl_calls": direct, "provider_vtable_calls": virtual, "unresolved_transfers": unresolved,
        }


def driver_slots():
    source, header = SOURCE.read_bytes(), HEADER.read_bytes()
    source_text = source.decode()
    declarations = re.findall(r"^\s*virtual .*?\b(\w+)\([^()]*\) = 0;\s*// (\d+)$",
                              header.decode(), re.MULTILINE)
    slots = {}
    stubs = set(map(int, re.findall(r"^\s*SAGIT_UNCLASSIFIED_SLOT\((\d+)\)", source_text, re.MULTILINE)))
    for name, number in declarations:
        slot = int(number)
        require(slot not in slots, f"duplicate driver slot {slot}")
        if name == f"unclassified{slot}":
            require(slot in stubs, f"missing Sagit stub for slot {slot}")
            slots[slot] = {"status": "unclassified_stub"}
        else:
            require(slot not in stubs and re.search(rf"\b{name}\([^)]*\) override\s*{{", source_text),
                    f"missing Sagit implementation for slot {slot}")
            slots[slot] = {"status": "implemented", "source_method": name}
    require(sorted(slots) == list(range(168, 252))
            and stubs == {i for i, row in slots.items() if row["status"] == "unclassified_stub"},
            "Sagit framebuffer declarations do not cover slots 168 through 251")
    inputs = {str(path.relative_to(ROOT)): sha256(data)
              for path, data in ((SOURCE, source), (HEADER, header))}
    return slots, inputs


def cross_check(rows, reference):
    require(reference["descriptor_size"] == DESCRIPTOR.size and reference["table_address"] == hex(TABLE),
            "legacy dispatch table layout mismatch")
    checked = {}
    for selector, slot in ANCHORS.items():
        prior = reference["selectors"][str(selector)]
        new = rows[selector]
        keys = ("entry_address", *FIELDS)
        require(prior["handler"] == new["handler_va_unslid"]
                and all(prior[key] == new[key] for key in keys), f"selector {selector}: descriptor mismatch")
        direct = next(ev for ev in prior["evidence"] if ev["kind"] == "direct_call")
        virtual = next(ev for ev in prior["evidence"] if ev["kind"] == "virtual_dispatch")
        require(virtual["slot"] == slot and virtual["vptr_byte_offset"] == slot * 8,
                f"selector {selector}: anchor slot mismatch")
        matching = [call for call in new["provider_vtable_calls"]
                    if call.get("wrapper_entry") == direct["target"]
                    and call.get("handler_bl") == {"address": direct["address"], "word": direct["words"][0]}
                    and call["address"] == virtual["branch_address"]
                    and call["word"] == virtual["branch_word"] and call["slot"] == slot
                    and call["loads"][1]["address"] == virtual["address"]
                    and [load["word"] for load in call["loads"][1:]] == virtual["words"]]
        require(len(matching) == 1, f"selector {selector}: provider callsite mismatch")
        checked[str(selector)] = {"slot": slot, "status": "match", "callsite": virtual["branch_address"]}
    return checked


def generate(kernelcache=STOCK):
    raw = kernelcache.read_bytes()
    digest = sha256(raw)
    require(digest == ABI["PINNED_SHA256"], f"kernelcache SHA-256 mismatch: {digest}")
    image = ABI["Image"](raw, runpy.run_path(str(ROOT / "tools/audit-20h392-hid-abi.py")))
    layout, _ = ABI["bundle_layout"](image)
    section_range = ABI["section_range"]
    text = Text(image, section_range(layout, "__TEXT_EXEC.__text"))
    stubs_start, stubs_end = section_range(layout, "__TEXT_EXEC.__stubs")
    bounds = image.read(BOUNDS_PC, "3I")
    require(bounds == (0x71015d08, 0x1a9f27e8, 0x370000a8), "selector upper bound changed")
    count = (bounds[0] >> 10) & 0xfff
    table_words = image.read(TABLE_PC - 8, "5I")
    require(table_words[:2] == (0xd280030a, 0x9b0a7d2a) and table_words[4] == 0x8b0a0123
            and ABI["address_pair"](TABLE_PC, *table_words[2:4], 9) == TABLE,
            "selector indexing or table address changed")
    table_size = DESCRIPTOR.size * count
    const_start, const_end = section_range(layout, "__DATA_CONST.__const")
    require(const_start <= TABLE and TABLE + table_size <= const_end, "table outside bundle __const")
    table = read_bytes(image, TABLE, table_size)
    descriptors = list(DESCRIPTOR.iter_unpack(table))
    handlers = sorted({row[0] for row in descriptors if row[0]})
    # Discover local callable entries from reachable BLs, then rescan with
    # the tighter boundary. An import stub or second-hop callee is never scanned.
    starts = [*handlers, text.end]
    wrapper_entries = {int(call["target"], 16)
                       for handler in handlers for call in text.scan(handler, starts)["direct_bl_calls"]
                       if text.contains(int(call["target"], 16))}
    starts = sorted({*starts, *wrapper_entries})
    bodies = {entry: text.scan(entry, starts) for entry in handlers}
    wrappers = {}

    def target_kind(address):
        if text.contains(address):
            return "bundle_text"
        if stubs_start <= address < stubs_end:
            return "bundle_import_stub"
        return "outside_bundle_text"

    def direct_calls(body):
        return [{**call, "target_kind": target_kind(int(call["target"], 16))}
                for call in body["direct_bl_calls"]]

    def unresolved_bl(call):
        return (call["target_kind"] != "bundle_import_stub"
                or call["x0_is_userclient"] or call["x0_is_provider"])

    rows = []
    for selector, (handler, *counts) in enumerate(descriptors):
        offset = selector * DESCRIPTOR.size
        row = {
            "selector": selector, "entry_address": hex(TABLE + offset),
            "raw_hex": table[offset:offset + DESCRIPTOR.size].hex(),
            "handler_va_unslid": hex(handler) if handler else None,
            "handler_va_wave3": hex(handler + SLIDE) if handler else None,
            **dict(zip(FIELDS, counts)),
            "direct_bl_calls": [], "provider_vtable_calls": [], "unresolved_transfers": [], "proven_slots": [],
            "classification": "null_handler",
        }
        rows.append(row)
        if not handler:
            continue
        body = bodies[handler]
        row["handler_scan"] = {key: body[key] for key in ("entry", "end_exclusive", "stop_reason")}
        row["provider_vtable_calls"] = list(body["provider_vtable_calls"])
        row["unresolved_transfers"] = list(body["unresolved_transfers"])
        for call in direct_calls(body):
            row["direct_bl_calls"].append(call)
            if call["target_kind"] != "bundle_text" or call["x0_is_provider"]:
                if unresolved_bl(call):
                    row["unresolved_transfers"].append({**call, "kind": "unfollowed_bl"})
                continue
            entry, proven_receiver = int(call["target"], 16), call["x0_is_userclient"]
            if (entry, proven_receiver) not in wrappers:
                wrappers[entry, proven_receiver] = text.scan(entry, starts, x0_is_userclient=proven_receiver)
            wrapper = wrappers[entry, proven_receiver]
            nested = direct_calls(wrapper)
            call["wrapper_scan"] = {key: wrapper[key] for key in ("entry", "end_exclusive", "stop_reason")}
            call["wrapper_scan"]["direct_bl_calls"] = nested
            link = {"wrapper_entry": wrapper["entry"],
                    "handler_bl": {key: call[key] for key in ("address", "word")}}
            row["provider_vtable_calls"].extend({**edge, **link} for edge in wrapper["provider_vtable_calls"])
            row["unresolved_transfers"].extend({**edge, **link} for edge in wrapper["unresolved_transfers"])
            row["unresolved_transfers"].extend({**edge, **link, "kind": "unfollowed_bl"}
                                               for edge in nested
                                               if unresolved_bl(edge))
        row["classification"] = (
            "proven_direct_vtable_slot" if row["provider_vtable_calls"] else
            "indirect_or_multi_hop" if row["unresolved_transfers"] else
            "no_provider_vtable_call_seen"
        )
        row["proven_slots"] = sorted({edge["slot"] for edge in row["provider_vtable_calls"]})

    prior_raw = REFERENCE.read_bytes()
    prior = json.loads(prior_raw)
    require(prior["kernelcache"]["sha256"] == digest, "legacy map refers to a different kernelcache")
    checked = cross_check(rows, prior["external_method_dispatch"])
    driver, driver_inputs = driver_slots()
    tables = {}
    for name in (FRAMEBUFFER, ABI["LEGACY"]):
        evidence = prior["vtables"][name]
        start, length = int(evidence["vptr"], 16), evidence["vtable_slot_count"]
        data = read_bytes(image, start, length * 8)
        require(sha256(data) == evidence["vtable_sha256"], f"stock {name} vtable digest mismatch")
        tables[name] = (start, struct.unpack(f"<{length}Q", data))

    hits = sorted({slot for row in rows for slot in row.get("proven_slots", [])})
    slots = []
    for slot in hits:
        row = {"slot": slot, "selectors": [r["selector"] for r in rows if slot in r.get("proven_slots", [])],
               "sagit": driver.get(slot, {"status": "inherited" if slot < 168 else "outside_sagit_vtable"}),
               "stock_vtables": {}}
        for name, (start, targets) in tables.items():
            if slot < len(targets):
                row["stock_vtables"][name] = {"entry_address": hex(start + slot * 8), "target": hex(targets[slot])}
        require(row["stock_vtables"], f"provider call references slot {slot} beyond both stock tables")
        slots.append(row)

    classes = Counter(row["classification"] for row in rows)
    return {
        "schema_version": 1,
        "kernelcache": {"build": "20H392", "path": os.path.relpath(kernelcache, ROOT),
                        "sha256": digest, "size": len(raw)},
        "legacy_map": {"path": str(REFERENCE.relative_to(ROOT)), "sha256": sha256(prior_raw)},
        "sagit_source_inputs": driver_inputs,
        "wave3_slide": "-0x1000000",
        "dispatch_table": {
            "address": hex(TABLE), "file_offset": hex(image.offset(TABLE, table_size)),
            "end_exclusive": hex(TABLE + table_size), "descriptor_size": DESCRIPTOR.size, "count": count,
            "bounds_instructions": [instruction(BOUNDS_PC + 4 * i, word) for i, word in enumerate(bounds)],
            "index_instructions": [instruction(TABLE_PC - 8 + 4 * i, word)
                                   for i, word in enumerate(table_words)],
        },
        "analysis_scope": {
            "max_wrapper_depth": 1, "provider_offset": hex(PROVIDER_OFFSET),
            "boundary": "First RET or next known callable entry within the bundle text.",
            "receiver": "Control-flow joins require matching register and compiler-private spill evidence.",
            "stock_vtables": "Targets are listed for each stock table containing the observed slot. "
                             "Static slot evidence does not determine the live provider subclass.",
            "classification": {
                "proven_direct_vtable_slot": "At least one proven provider call in the handler or a direct wrapper.",
                "indirect_or_multi_hop": "No proven provider call and at least one unresolved control transfer.",
                "no_provider_vtable_call_seen": "No provider call or unresolved transfer in the scan scope. "
                                                "Ordinary import stubs are recorded as BLs and not traversed.",
                "null_handler": "Zero function pointer in the stock descriptor.",
            },
        },
        "legacy_cross_check": checked,
        "selectors": rows,
        "proven_vtable_slots": slots,
        "sagit_framebuffer_slots": driver,
        "summary": {
            "selector_count": count, "null_handlers": classes["null_handler"],
            "non_null_handlers": count - classes["null_handler"], "unique_non_null_handlers": len(handlers),
            "classification_counts": {kind: classes[kind] for kind in (
                "proven_direct_vtable_slot", "indirect_or_multi_hop", "no_provider_vtable_call_seen", "null_handler"
            )},
            "distinct_proven_slots": hits,
            "sagit_implemented_slots_hit": [row["slot"] for row in slots if row["sagit"]["status"] == "implemented"],
            "sagit_unclassified_stubs_hit": [row["slot"] for row in slots if row["sagit"]["status"] == "unclassified_stub"],
        },
    }


def main():
    try:
        report = generate()
        payload = report_bytes(report)
        REPORT.write_bytes(payload)
    except (OSError, ValueError, KeyError) as error:
        print(f"Framebuffer selector audit failed: {error}", file=sys.stderr)
        return 1
    print(f"{report['summary']['selector_count']} selectors, SHA-256 {sha256(payload)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
