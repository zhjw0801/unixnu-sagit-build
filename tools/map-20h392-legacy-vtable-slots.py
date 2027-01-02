#!/usr/bin/env python3
"""Map native display requirements against the pinned 20H392 ARM64 image."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct


ROOT = Path(__file__).resolve().parents[1]
ABI = runpy.run_path(str(ROOT / "tools/extract-20h392-legacy-display-abi.py"))
PINNED_SHA256 = ABI["PINNED_SHA256"]
ABI_SHA256 = "38a6fa556aea6fc5c8cba179097c8477e17ffb832b8b6decd8b71242e96f9156"
REPORT = ROOT / "reports/m8-pre-20h392-legacy-vtable-map.json"
LEGACY = ABI["LEGACY"]
FRAMEBUFFER = "IOMobileFramebuffer"
SERVICE = "IOMobileFramebufferService"
CLIENT = "IOMobileFramebufferUserClient"
REQUEST = "IOMFBSwapIORequest"
CLASSES = (FRAMEBUFFER, SERVICE, LEGACY, CLIENT, REQUEST)
KERNEL_BASES = ("IOService", "IOUserClient", "OSObject")
MOBILE_SOURCE = ABI["SOURCE"].with_name("NativeMobileDisplay.cpp")
MOBILE_HEADER = MOBILE_SOURCE.with_name("OriginalMobileFramebufferABI.h")
require = ABI["require"]


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def report_bytes(result):
    return (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()


class BinaryEvidence:
    def __init__(self, raw, abi):
        tools = ROOT / "tools"
        macho = runpy.run_path(str(tools / "audit-20h392-hid-abi.py"))
        symbols = runpy.run_path(str(tools / "recover-20h392-hid-device-abi.py"))["_symbols"]
        self.image = ABI["Image"](raw, macho)
        self.symbols = {name: address for name, kind, _, address in symbols(raw, self.image.symtab)
                        if kind & 0xee == 0x0e}
        layout, segments = ABI["bundle_layout"](self.image)
        require(layout == abi["bundle"], "stock bundle does not match ABI report")
        self.ranges = macho["_executable_vm_ranges"](self.image.segments, segments)
        self.pure = self.symbols["___cxa_pure_virtual"]
        registrations, _, _ = ABI["registrations"](self.image, layout, segments, self.symbols)
        ABI["vtables"](self.image, layout, segments, registrations, self.symbols)
        self.rows = {row["name"]: row for row in abi["classes"] if row["name"] in CLASSES}
        for row in registrations:
            if row["name"] in self.rows:
                expected = self.rows[row["name"]]
                require(set(expected) - set(row) == {"superclass"}
                        and all(expected.get(key) == value for key, value in row.items()),
                        f"{row['name']} does not match ABI report")
        self.bases = {}
        self.slots = {}
        for name in KERNEL_BASES:
            symbol = f"__ZTV{len(name)}{name}"
            start = self.symbols[symbol]
            require(self.image.read(start, "2Q") == (0, 0), f"bad {name} vtable header")
            vptr = start + 16
            targets = []
            while self.is_code(target := self.image.read(vptr + 8 * len(targets), "Q")[0]):
                targets.append(target)
            require(targets and target == 0, f"unverified {name} vtable boundary")
            self.bases[name] = {"symbol": symbol, "vtable_start": hex(start), "vptr": hex(vptr),
                                "end_exclusive": hex(vptr + 8 * len(targets)),
                                "slot_count": len(targets)}
            self.slots[name] = targets
        for name in CLASSES:
            row = self.rows[name]
            parent = row["superclass"]
            parent_meta = (int(self.rows[parent]["metaclass"], 16) if parent in self.rows
                           else self.symbols[f"__ZN{len(parent)}{parent}10gMetaClassE"])
            require(int(row["super_metaclass"], 16) == parent_meta, f"bad parent for {name}")
            count = row["vtable_slot_count"]
            self.slots[name] = self.image.read(int(row["vptr"], 16), f"{count}Q")
        self.strings = ABI["section_range"](layout, "__TEXT.__cstring")
        self.text = ABI["section_range"](layout, "__TEXT_EXEC.__text")
        self.claims = {name: {} for name in CLASSES}

    def is_code(self, pointer):
        return pointer % 4 == 0 and self.image.macho["_is_executable_pointer"](pointer, self.ranges)

    def code(self, address, *words):
        require(self.text[0] <= address and address + 4 * len(words) <= self.text[1]
                and self.image.read(address, f"{len(words)}I") == words,
                f"instruction evidence mismatch at {address:#x}")
        return {"kind": "instructions", "address": hex(address),
                "words": [f"{word:08x}" for word in words]}

    def string(self, pc, register, address, literal):
        page, add = self.image.read(pc, "2I")
        require(ABI["address_pair"](pc, page, add, register) == address
                and self.image.cstring(address, self.strings) == literal,
                f"cstring evidence mismatch at {pc:#x}")
        return {**self.code(pc, page, add), "kind": "cstring_reference",
                "cstring_address": hex(address), "string": literal}

    def bl(self, pc, target):
        word, = self.image.read(pc, "I")
        require(ABI["bl"](pc, word) == target, f"BL evidence mismatch at {pc:#x}")
        return {**self.code(pc, word), "kind": "direct_call", "target": hex(target)}

    def dispatch(self, start, branch, cls, index):
        # These probes use x8 to fetch the address point and the target; the
        # fixture-specific intervening words are checked separately as needed.
        byte_offset = 8 * index
        ev = self.code(start, 0xf9400008, 0xf9400108 | (index << 10))
        call = self.code(branch, 0xd63f0100)
        return {**ev, "kind": "virtual_dispatch", "branch_address": call["address"],
                "branch_word": call["words"][0], "vptr_byte_offset": byte_offset,
                "table": cls, "slot": index}

    def anchor(self, cls, parent, symbol):
        target = self.symbols[symbol]
        base = self.slots[parent]
        require(base.count(target) == 1, f"ambiguous kernel anchor {symbol}")
        index = base.index(target)
        vptr = int(self.bases[parent]["vptr"], 16)
        return index, {"kind": "kernel_vtable_anchor", "symbol": symbol,
                       "target": hex(target), "table": parent, "slot": index,
                       "entry_address": hex(vptr + 8 * index),
                       "stock_child_target": hex(self.slots[cls][index])}

    def claim(self, cls, index, name, note, *evidence, status="proven"):
        require(index not in self.claims[cls] and evidence, f"duplicate or unsupported claim {cls}[{index}]")
        self.claims[cls][index] = {"name": name, "status": status,
                                   "note": note, "evidence": list(evidence)}
        return {"table": cls, "slot": index}

    def slot_target(self, cls, index, target):
        row = self.rows[cls]
        address = int(row["vptr"], 16) + 8 * index
        require(self.slots[cls][index] == target, f"target mismatch for {cls}[{index}]")
        return {"kind": "vtable_entry", "table": cls, "slot": index,
                "entry_address": hex(address), "target": hex(target)}

    def vtables(self):
        result = {}
        for name in CLASSES:
            row = self.rows[name]
            parent = row["superclass"]
            own = self.slots[name]
            before = self.slots[parent]
            vptr = int(row["vptr"], 16)
            parent_vptr = int((self.rows.get(parent) or self.bases[parent])["vptr"], 16)
            entries = []
            for index, target in enumerate(own):
                parent_target = before[index] if index < len(before) else None
                relation = ("added" if parent_target is None else
                            "inherited" if parent_target == target else "overridden")
                entries.append({
                    "index": index, "entry_address": hex(vptr + 8 * index),
                    "target": hex(target), "parent_target": None if parent_target is None else hex(parent_target),
                    "parent_entry_address": None if parent_target is None else hex(parent_vptr + 8 * index),
                    "relation": relation, "pure_virtual": target == self.pure,
                    **self.claims[name].get(index, {"status": "unrecovered"}),
                })
            changed = [ent["index"] for ent in entries if ent["relation"] == "overridden"]
            if parent in self.rows:
                require(changed == row["inherited_slot_targets_changed"], f"diff mismatch for {name}")
            pure = [ent["index"] for ent in entries if ent["pure_virtual"]]
            require(pure == row["pure_virtual_slots"], f"pure virtual mismatch for {name}")
            layout_keys = ("vptr", "vtable_start", "vtable_end_exclusive", "vtable_sha256",
                           "vtable_slot_count", "sizeof", "sizeof_instruction", "metaclass",
                           "super_metaclass", "get_metaclass_slot", "instance_vptr_writes")
            result[name] = {
                **{key: row[key] for key in layout_keys}, "parent": parent, "slots": entries,
                "diff": {"parent_slot_count": len(before), "inherited": len(before) - len(changed),
                         "changed_slots": changed, "added": len(own) - len(before),
                         "pure_virtual_slots": pure,
                         "implemented_parent_pure_virtual_slots": [
                             index for index in changed if before[index] == self.pure and own[index] != self.pure
                         ]},
            }
        return result


# Additional calls on the display itself, qualified IOKit calls, and the
# original-family wrappers declared in the source. The source hash fixes the
# audited overloads, receivers and conditional paths for these line references.
ADDITIONAL_CALLS = {
    "IOService::registerService": (567,),
    "getWorkLoop": (311, 462, 477, 484, 495, 496),
    "getProvider": (973, 995),
    "PMinit": (543,), "PMstop": (490, 498, 548),
    "joinPMtree": (545,), "registerPowerDriver": (546,), "changePowerStateToPriv": (547,),
    "getProperty": (974, 1190),
    "setProperty(OSObject *)": (520, 1092, 1093, 1177),
    "setProperty(const char *)": (1173,),
    "setProperty(unsigned long long, unsigned int)": (1212,),
    "mapDeviceMemoryWithIndex": (1000,),
    "retain": (1179,), "release": (1182, 1202),
    "getDotPitch": (1082, 1136), "kickSwapQueue": (415, 783, 790, 813),
    "native_legacy_set_refresh_properties": (566,), "native_legacy_vsync_notify": (453,),
    "native_legacy_swap_info_dispatch": (858, 859), "native_legacy_hotplug_notify": (1020,),
    "nativeSendAsyncResult": (880,),
}
KERNEL_METHODS = {
    "free": "__ZN9IOService4freeEv",
    "start": "__ZN9IOService5startEPS_",
    "stop": "__ZN9IOService4stopEPS_",
    "newUserClient": "__ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient",
    "registerService": "__ZN9IOService15registerServiceEj",
    "setPowerState": "__ZN9IOService13setPowerStateEmPS_",
    "getWorkLoop": "__ZNK9IOService11getWorkLoopEv",
    "getProvider": "__ZNK9IOService11getProviderEv",
    "PMinit": "__ZN9IOService6PMinitEv",
    "PMstop": "__ZN9IOService6PMstopEv",
    "joinPMtree": "__ZN9IOService10joinPMtreeEPS_",
    "registerPowerDriver": "__ZN9IOService19registerPowerDriverEPS_P14IOPMPowerStatem",
    "getProperty": "__ZNK15IORegistryEntry11getPropertyEPKc",
    "setProperty(OSObject *)": "__ZN15IORegistryEntry11setPropertyEPKcP8OSObject",
    "setProperty(const char *)": "__ZN15IORegistryEntry11setPropertyEPKcS1_",
    "setProperty(unsigned long long, unsigned int)": "__ZN15IORegistryEntry11setPropertyEPKcyj",
    "mapDeviceMemoryWithIndex": "__ZN9IOService24mapDeviceMemoryWithIndexEjj",
    "retain": "__ZNK8OSObject6retainEv",
    "release": "__ZNK8OSObject7releaseEv",
}


def direct_symbol(binary, name):
    return {"kind": "kernel_symbol", "symbol": name, "address": hex(binary.symbols[name])}


def map_mobile_display(b, layouts, dispatch_table):
    source_raw = (ROOT / MOBILE_SOURCE).read_bytes()
    header_raw = (ROOT / MOBILE_HEADER).read_bytes()
    source = source_raw.decode().splitlines()
    header = header_raw.decode().splitlines()
    require(re.search(r"sizeof\(IOMobileFramebuffer\)\s*==\s*144", header_raw.decode()),
            "iOS 17 framebuffer sizeof assertion changed")
    virtuals = [(line_no, line.strip()) for line_no, line in enumerate(header, 1)
                if line.strip().startswith("virtual ")]
    require(len(virtuals) == 94, "iOS 17 framebuffer declaration count changed")
    reference_slots = {}
    for slot, (line_no, declaration) in enumerate(virtuals, 168):
        if match := re.search(r"\bunclassified(\d+)\(", declaration):
            require(int(match[1]) == slot, "iOS 17 framebuffer slot sequence changed")
        else:
            method = re.search(r"(\w+)\(", declaration)
            require(method is not None, "missing iOS 17 framebuffer method")
            reference_slots[method[1]] = (slot, line_no, declaration)

    methods = {}

    def record(name, slot, target, operation, note, *evidence):
        declarations = [(number, line.strip()) for number, line in enumerate(source, 1)
                        if re.search(rf"\b{name}\(.*\)\s*override\s*{{", line)]
        require(len(declarations) == 1, f"expected one NativeMobileDisplay::{name} override")
        source_line, declaration = declarations[0]
        ref_slot, header_line, header_declaration = reference_slots[name]
        claim = b.claim(FRAMEBUFFER, slot, name, note,
                        b.slot_target(FRAMEBUFFER, slot, b.pure),
                        b.slot_target(SERVICE, slot, b.pure),
                        b.slot_target(LEGACY, slot, target), *evidence)
        methods[name] = {
            "status": "proven", "stock_slot": claim["slot"], "stock_operation": operation,
            "stock_implementation": hex(target), "reference_slot": ref_slot,
            "source_declaration": declaration.split(" override", 1)[0], "source_line": source_line,
            "reference_declaration": header_declaration, "reference_line": header_line,
        }

    index, external = b.anchor(
        CLIENT, "IOUserClient",
        "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv")
    record("beforeExternalMethod", 182, 0xfffffff005c32684, "external-method preflight",
           "The anchored externalMethod calls the display with no extra arguments. "
           "A nonzero w0 returns before dispatch; the Legacy implementation returns zero.",
           external, b.slot_target(CLIENT, index, 0xfffffff005c0d2a0),
           b.code(0xfffffff005c0d31c, 0xf9406d00),
           b.dispatch(0xfffffff005c0d320, 0xfffffff005c0d328, FRAMEBUFFER, 182),
           b.code(0xfffffff005c0d32c, 0xb9001fe0, 0xb9401fe8, 0x71000108, 0x1a9f17e8,
                  0x370000a8, 0x14000001, 0xb9401fe8, 0xb81fc3a8, 0x14000054),
           b.code(0xfffffff005c32684, 0xd10043ff, 0xf90007e0, 0x52800000, 0x910043ff, ABI["RET"]))

    index, stop = b.anchor(CLIENT, "IOUserClient", "__ZN9IOService4stopEPS_")
    record("releaseClientState", 193, 0xfffffff005c2afb8, "hdcp_client_will_stop",
           "This is the stop-time binding described in NativeMobileDisplay.cpp. The stock "
           "client passes itself and checks w0. The failure string identifies the stock hook "
           "as HDCP-specific, and the Legacy implementation clears state for the matching client.",
           stop, b.slot_target(CLIENT, index, 0xfffffff005c0b71c),
           b.code(0xfffffff005c0b7f4, 0xf94017e1, 0xf9406c20),
           b.dispatch(0xfffffff005c0b7fc, 0xfffffff005c0b804, FRAMEBUFFER, 193),
           b.code(0xfffffff005c0b808, 0xb81e43a0, 0xb85e43a8, 0x71000108, 0x1a9f17e8, 0x370001a8),
           b.string(0xfffffff005c0b82c, 10, 0xfffffff004f582cf,
                    "virtual void IOMobileFramebufferUserClient::stop(IOService *)"),
           b.string(0xfffffff005c0b83c, 0, 0xfffffff004f582a3,
                    "%s: hdcp_client_will_stop failed with 0x%x\n"),
           b.code(0xfffffff005c2afb8, 0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xf81f83a0, 0xf9000be1),
           b.code(0xfffffff005c2afdc, 0xf94007e8, 0xf94ad508, 0xf9400be9, 0xeb090108, 0x1a9f17e8),
           b.code(0xfffffff005c2b058, 0xf94007e8, 0xf90af91f),
           b.code(0xfffffff005c2b074, 0x52800000, 0xa9427bfd, 0x9100c3ff, ABI["RET"]))

    dimensions_selector = dispatch_table["selectors"]["8"]
    record("getDisplayDimensions", 246, 0xfffffff005c327ac, "display width and height query",
           "Selector 8 passes two 32-bit output destinations through its wrapper and returns "
           "them in order. The Legacy implementation writes the fields that the binary labels "
           "width and height in its property publisher.",
           *dimensions_selector["evidence"],
           b.code(0xfffffff005c0dbb4, 0x910043e1, 0xb90013e8, 0xb90013ff,
                  0x910033e2, 0xb9000fe8, 0xb9000fff, 0xf85f83a0),
           b.code(0xfffffff005c0dbd8, 0xb94013e8, 0xf9400fe9, 0xf9402529, 0xf9000128,
                  0xb9400fe8, 0xf9400fe9, 0xf9402529, 0xf9000528),
           b.code(0xfffffff005c0c0bc, 0xf9406d00, 0xf9400be1, 0xf94007e2),
           b.code(0xfffffff005c0c0d4, 0x52800000, 0xa9427bfd, 0x9100c3ff, ABI["RET"]),
           b.code(0xfffffff005c327ac, 0xd10083ff, 0xf9000fe0, 0xf9000be1, 0xf90007e2),
           b.code(0xfffffff005c327d8, 0xf94003e8, 0xb9545908, 0xf9400be9, 0xb9000128),
           b.code(0xfffffff005c32800, 0xf94003e8, 0xb9545d08, 0xf94007e9, 0xb9000128,
                  0x14000001, 0x910083ff, ABI["RET"]),
           b.code(0xfffffff005c2bae4, 0xb9545902),
           b.string(0xfffffff005c2bae8, 1, 0xfffffff004f5dfdb, "width"),
           b.bl(0xfffffff005c2baf8, 0xfffffff005c2b804),
           b.code(0xfffffff005c2bb08, 0xb9545d02),
           b.string(0xfffffff005c2bb0c, 1, 0xfffffff004f5dfe1, "height"),
           b.bl(0xfffffff005c2bb14, 0xfffffff005c2b804))

    row = b.rows[FRAMEBUFFER]
    require((row["sizeof"], row["vtable_slot_count"]) == (144, 252), "20H392 mobile ABI mismatch")
    return {
        "stock": {"build": "20H392", "table": FRAMEBUFFER, "sizeof": row["sizeof"],
                  "slot_count": row["vtable_slot_count"], "layout_evidence": layouts[FRAMEBUFFER]["evidence"]},
        "reference": {"build": "iOS 17", "sizeof": 144, "slot_count": 168 + len(virtuals),
                      "path": MOBILE_HEADER.as_posix(), "sha256": sha256(header_raw)},
        "source": {"path": MOBILE_SOURCE.as_posix(), "sha256": sha256(source_raw)},
        "methods": methods, "static_abi_qualified": False,
        "note": "The equal class sizes coexist with ten fewer virtual entries in 20H392. "
                "The stock slots are identified by 20H392 virtual dispatch and implementation bytes.",
    }


def map_methods(b, requirements):
    def record(name, cls, slot, note, *evidence, status="proven"):
        location = b.claim(cls, slot, name, note, *evidence, status=status)
        requirements[name].update(status=status, evidence=[{"kind": "vtable_claim", **location}])

    for name, symbol in KERNEL_METHODS.items():
        index, anchor = b.anchor(LEGACY, "IOService", symbol)
        record(name, LEGACY, index,
               "Named mangled kernel symbol fixes the overload in the IOService address point. "
               "The primary inheritance chain and stock table entry fix the Legacy target.", anchor)
    b.claims[LEGACY][86]["evidence"].append(b.string(
        0xfffffff005c1a930, 8, 0xfffffff004f5c83c,
        "virtual bool IOMobileFramebufferLegacy::start(IOService *)"))
    b.claims[LEGACY][87]["evidence"].append(b.string(
        0xfffffff005c1c020, 8, 0xfffffff004f5cc88,
        "virtual void IOMobileFramebufferLegacy::stop(IOService *)"))
    requirements["IOService::registerService"].update(
        status="proven", evidence=[direct_symbol(b, KERNEL_METHODS["registerService"])])
    for name, symbol in (
        ("changePowerStateToPriv", "__ZN9IOService22changePowerStateToPrivEm"),
        ("nativeSendAsyncResult", "__ZN12IOUserClient28sendAsyncResult64WithOptionsEPyiS0_jj"),
    ):
        requirements[name].update(status="proven", evidence=[direct_symbol(b, symbol)])

    record("startHardware", LEGACY, 274, "The Legacy start path tests bit 0 of the return, logs "
           "start_hardware failure on false, and calls the next hook only on success.",
           b.dispatch(0xfffffff005c1b5d4, 0xfffffff005c1b5dc, LEGACY, 274),
           b.code(0xfffffff005c1b5e0, 0x370000e0, 0x14000001, 0xf9404fe0),
           b.string(0xfffffff005c1b5ec, 1, 0xfffffff004f5cc01, "start_hardware failed\n"),
           b.code(0xfffffff005c25e44, 0xd10043ff, 0xf90007e0, 0x52800008, 0x12000100, 0x910043ff, ABI["RET"]))
    refresh_name = b.string(0xfffffff005c316c8, 8, 0xfffffff004f5ea2e,
                            "bool IOMobileFramebufferLegacy::setDisplayRefreshProperties()")
    record("getRefreshAttributes", LEGACY, 287, "The named refresh publisher dispatches with an output "
           "array and a boolean, tests the boolean result, then publishes the returned 64-bit interval.",
           refresh_name, b.dispatch(0xfffffff005c316a8, 0xfffffff005c316b8, LEGACY, 287),
           b.code(0xfffffff005c316b0, 0x9100a3e1, 0x12000122, 0xd63f0100, 0x370001c0),
           b.code(0xfffffff005c314cc, 0xf81f83a0, 0xf81f03a1, 0x52800028, 0x0a080048),
           b.string(0xfffffff005c31700, 1, 0xfffffff004f5ea6c, "displayMinRefreshInterval"))
    requirements["native_legacy_set_refresh_properties"].update(
        status="proven", evidence=[refresh_name, b.code(0xfffffff005c3160c, ABI["RET"], 0xd10203ff),
                                   {"kind": "function_entry", "address": "0xfffffff005c31610"}])
    record("getDotPitch", LEGACY, 188, "This implementation reads dot-pitch, stores a 32-bit "
           "result through x1, and returns IOReturn in w0.",
           b.code(0xfffffff005c2b128, 0xd10143ff, 0xa9047bfd, 0x910103fd, 0xf81f83a0, 0xf81f03a1),
           b.string(0xfffffff005c2b184, 1, 0xfffffff004f5df4d, "dot-pitch"),
           b.code(0xfffffff005c2b244, 0xb94017e8, 0xf85f03a9, 0xb9000128, 0xb85ec3a0))
    record("getColorRemapMode", LEGACY, 206, "The stock cstring identifies the method and its const "
           "qualifier. The implementation writes a 32-bit enum and returns 0xe00002c7. "
           "The source override omits const, so its declaration needs reconciliation.",
           b.code(0xfffffff005c28ed4, 0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xf81f83a0, 0xf9000be1),
           b.string(0xfffffff005c28f10, 8, 0xfffffff004f5db3c,
                    "virtual IOMFBStatus IOMobileFramebufferLegacy::get_color_remap_mode(DisplayColorRemapMode *) const"),
           b.code(0xfffffff005c28efc, 0xf9400be9, 0x528000c8, 0xb9000128),
           b.code(0xfffffff005c28f2c, 0x528058e0, 0x72bc0000),
           status="partial")
    record("validateSwap", LEGACY, 282, "The queue dispatches with a request pointer and tests "
           "bit 0 of the result. The false edge logs verify_swap failure. Request layout is tracked separately.",
           b.dispatch(0xfffffff005c245b0, 0xfffffff005c245b8, LEGACY, 282),
           b.code(0xfffffff005c245a8, 0xf94067e0, 0xf85303a1),
           b.code(0xfffffff005c245bc, 0x52800028, 0x0a080008, 0x3811f3a8, 0x3851f3a8, 0x37000288),
           b.string(0xfffffff005c24600, 0, 0xfffffff004f5d5c1, "%s: verify_swap failed for swap id: %d\n"),
           b.code(0xfffffff005c28d10, 0xd10043ff, 0xf90007e0, 0xf90003e1, 0x52800008,
                  0x12000100, 0x910043ff, ABI["RET"]))
    record("completeCurrentSwap", LEGACY, 281, "The no-extra-argument wrapper supplies true to "
           "the completion routine. That routine reports the request at this+0x1308, releases "
           "it and clears the field before waking the work loop.",
           b.code(0xfffffff005c28ce4, 0xd10083ff, 0xa9017bfd, 0x910043fd, 0xf90007e0,
                  0xf94007e0, 0x52800028, 0x12000101),
           b.bl(0xfffffff005c28d00, 0xfffffff005c1e12c),
           b.code(0xfffffff005c1e234, 0xf9498408, 0xb9431501),
           b.code(0xfffffff005c1e75c, 0xf9498500, 0xf9400008, 0xf9401508, 0xd63f0100,
                  0xf94013e8, 0xf909851f))
    record("applyStateRequest", LEGACY, 336, "Stock callers pass a 20-byte stack request in x1 "
           "and a boolean in w2, and gated callers save the 32-bit status. The target tests "
           "words at +0 and +8 before updating separate display fields from +4 and +0xc. "
           "The semantics of the source initializer and the full request type remain open.",
           b.slot_target(LEGACY, 336, 0xfffffff005c2a1d8),
           b.dispatch(0xfffffff005c28cc8, 0xfffffff005c28cd4, LEGACY, 336),
           b.dispatch(0xfffffff005c1f104, 0xfffffff005c1f114, LEGACY, 336),
           b.code(0xfffffff005c1f110, 0x12000122, 0xd63f0100, 0xb81e43a0),
           b.code(0xfffffff005c2a1ec, 0x52800029, 0x0a090048, 0x381ef3a8),
           b.code(0xfffffff005c2a200, 0x52801548, 0x381ee3a8, 0xf85f03a8, 0x39404108),
           b.code(0xfffffff005c2a254, 0xf9400be9, 0xf85f03a8, 0xb9400508, 0xb9147528),
           b.code(0xfffffff005c2a270, 0xf85f03a8, 0xb9400908),
           b.code(0xfffffff005c2a2a8, 0xf9400be9, 0xf85f03a8, 0xb9400d08, 0xb9147928),
           b.code(0xfffffff005c2a2f4, 0xb9400fe0, 0xa9437bfd, 0x910103ff, ABI["RET"]),
           status="partial")
    record("collectCompletionReports", LEGACY, 321, "The completion path passes the current request's "
           "swap ID and three zero arguments to this pure slot. The call alone does not establish "
           "the unused output types or the ignored return type.",
           b.code(0xfffffff005c1e234, 0xf9498408, 0xb9431501),
           b.dispatch(0xfffffff005c1e23c, 0xfffffff005c1e250, LEGACY, 321),
           b.slot_target(LEGACY, 321, b.pure),
           b.code(0xfffffff005c1e244, 0xd2800003, 0xaa0303e2, 0x52800004, 0xd63f0100,
                  0xb94017e8, 0xb9003fe8, 0xb9003fff),
           status="partial")
    index, anchor = b.anchor(CLIENT, "IOUserClient",
                             "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv")
    b.claim(CLIENT, index, "externalMethod", "Named IOUserClient anchor plus bounds and descriptor-table load.",
            anchor, b.code(0xfffffff005c0d2f0, 0xb85ec3a8, 0x71015d08, 0x1a9f27e8),
            b.code(0xfffffff005c0d47c, 0xf0008ee9, 0x913d6129, 0x8b0a0123))
    dispatch_table = selectors(b, requirements)
    type_table = ABI["address_pair"](0xfffffff005c29150, *b.image.read(0xfffffff005c29150, "2I"), 10)
    require(type_table == 0xfffffff005c291ec, "notification jump table address mismatch")
    relative, = b.image.read(type_table + 5 * 4, "i")
    require(0xfffffff005c29158 + relative == 0xfffffff005c29168, "notification type 5 case mismatch")
    record("kickSwapQueue", LEGACY, 276, "The stock queue success path and selector 72's "
           "type-5 notification-registration case dispatch the same no-argument, void stub.",
           *dispatch_table["selectors"]["72"]["evidence"],
           {**b.code(0xfffffff005c29150, 0x9000000a, 0x9107b14a, 0x10000008, 0xb8ab7949,
                     0x8b090108, 0xd61f0100), "case": 5, "case_entry": hex(type_table + 5 * 4),
            "relative_offset": relative, "case_target": hex(0xfffffff005c29158 + relative)},
           b.dispatch(0xfffffff005c29184, 0xfffffff005c2918c, LEGACY, 276),
           b.dispatch(0xfffffff005c24ffc, 0xfffffff005c25004, LEGACY, 276),
           b.code(0xfffffff005c272b8, 0xd10043ff, 0xf90007e0, 0x910043ff, ABI["RET"]))
    return dispatch_table


def selectors(b, requirements):
    pc = 0xfffffff005c0d47c
    page, add = b.image.read(pc, "2I")
    table = ABI["address_pair"](pc, page, add, 9)
    require(table == 0xfffffff006decf58, "external method descriptor address mismatch")
    # Each descriptor is one function pointer and four 32-bit IOExternalMethodDispatch counts.
    observations = {}
    for selector, handler, counts, call, callee, load, branch, index in (
        (6, 0xfffffff005c0da40, (3, 0, 0, 0), 0xfffffff005c0da8c, 0xfffffff005c0bf0c,
         0xfffffff005c0bf54, 0xfffffff005c0bf5c, 176),
        (8, 0xfffffff005c0db94, (0, 0, 2, 0), 0xfffffff005c0dbd0, 0xfffffff005c0c0a0,
         0xfffffff005c0c0c8, 0xfffffff005c0c0d0, 246),
        (72, 0xfffffff005c0eb44, (4, 0, 0, 0), 0xfffffff005c0eb9c, 0xfffffff005c0c9ec,
         0xfffffff005c0cad0, 0xfffffff005c0cad8, 208),
        (74, 0xfffffff005c0ec04, (1, 0, 1, 64), 0xfffffff005c0ec40, 0xfffffff005c0cc14,
         0xfffffff005c0cc54, 0xfffffff005c0cc5c, 212),
    ):
        address = table + 24 * selector
        require(b.image.read(address, "Q4I") == (handler, *counts), f"selector {selector} mismatch")
        observations[str(selector)] = {
            "entry_address": hex(address), "handler": hex(handler),
            "scalar_input_count": counts[0], "structure_input_size": counts[1],
            "scalar_output_count": counts[2], "structure_output_size": counts[3],
            "evidence": [b.bl(call, callee),
                         b.dispatch(load, branch, FRAMEBUFFER if selector == 8 else LEGACY, index)],
        }
    b.claim(LEGACY, 212, "supportedFrameInfo", "Selector 74 dispatches to this pure slot with a "
            "64-byte structure output. The stock caller puts a zero-initialized local count in "
            "x2 and the structure buffer in x3, copies the count to scalar output, and returns "
            "w0. The source declares an additional x4 mask pointer.",
            *observations["74"]["evidence"], b.code(0xfffffff005c0cc48, 0xf9406d00, 0xb85f43a1, 0xf9400be3),
            b.code(0xfffffff005c0cc34, 0x910033e2, 0x3201f3e9, 0xb9000fe9, 0xb9000fff),
            b.code(0xfffffff005c0cc60, 0xb9000be0, 0xb9400fe8, 0xf9400fe9, 0xf9000128, 0xb9400be0),
            status="partial")
    requirements["supportedFrameInfo"].update(
        status="partial", evidence=[{"kind": "vtable_claim", "table": LEGACY, "slot": 212},
                                    {"kind": "selector", "selector": 74}])
    return {"table_address": hex(table), "descriptor_size": 24, "selectors": observations}


def source_requirements(contract, source):
    requirements = {}

    def add(name, role, lines):
        row = requirements.setdefault(name, {"status": "unrecovered", "source": {}, "evidence": []})
        row["source"][role] = list(lines)
        if role == "override":
            row["declarations"] = [
                source[line - 1].strip().split(" override", 1)[0] for line in lines
            ]

    for field, role in (("named_overrides", "override"), ("qualified_base_calls", "qualified_super_call"),
                        ("framebuffer_helpers", "family_helper"), ("layout_offsets", "field_dependency"),
                        ("base_and_request_types", "type_dependency")):
        for name, lines in contract[field].items():
            add(name, role, lines)
    for name, lines in ADDITIONAL_CALLS.items():
        token = name.split("(")[0].split("::")[-1]
        require(all(re.search(r"\b" + re.escape(token) + r"\s*\(", source[line - 1]) for line in lines),
                f"source call inventory line mismatch for {name}")
        add(name, "helper_call", lines)
    for name, lines in contract["structors_macro"].items():
        add(name, "structor_macro", lines)
    add("NATIVE_LEGACY_LEAVES", "opaque_override_expansion",
        contract["configuration_macros"]["NATIVE_LEGACY_LEAVES"])
    add("initialized", "field_dependency", (543,))
    add("SwapInfoBlob", "type_dependency", (840, 841))
    add("primary_base_alignment", "type_dependency", (190,))
    add("zero_initialized_OSObject_allocation", "type_dependency", (204, 843))
    return requirements


def map_layout_and_gaps(b, requirements):
    sizes = {}
    for name in CLASSES:
        row = b.rows[name]
        getter = int(row["get_metaclass_target"], 16)
        base = {CLIENT: "IOUserClient", REQUEST: "OSObject"}.get(name, "IOService")
        index, anchor = b.anchor(name, base, f"__ZNK{len(base)}{base}12getMetaClassEv")
        require(index == row["get_metaclass_slot"] and getter == b.slots[name][index],
                f"metaclass slot mismatch for {name}")
        meta_words = b.image.read(getter + 8, "2I")
        b.claim(name, index, "getMetaClass", "Named kernel base slot and verified getter for the "
                "stock class's registered metaclass.", anchor, b.code(getter + 8, *meta_words))
        pc = int(row["sizeof_instruction"], 16)
        ev = b.code(pc, 0x52800003 | row["sizeof"] << 5)
        write, = row["instance_vptr_writes"]
        materialize = int(write["materialized_at"], 16)
        page, add = b.image.read(materialize, "2I")
        sizes[name] = {"sizeof": row["sizeof"], "primary_vptr_offset": 0, "evidence": [
            ev, b.code(materialize, page, add, 0x91004108),
            b.code(int(write["stored_at"], 16), 0xf9000008),
        ]}
    ctor = b.bl(0xfffffff005c19bec, 0xfffffff005c0f86c)
    requirements[LEGACY].update(status="partial", evidence=sizes[LEGACY]["evidence"] + [ctor],
                                note="Stock object extent, primary vptr and parent constructor are verified. "
                                     "Complete field layout, alignment and source declarations remain open.")
    for name in ("OSDeclareDefaultStructors", "OSDefineMetaClassAndStructors"):
        requirements[name].update(status="partial", evidence=[ctor, *sizes[LEGACY]["evidence"]],
                                  note="The stock parent constructor and primary vptr store are observed. "
                                       "The complete source macro/linkage contract remains open.")
    state_access = b.code(0xfffffff005c2a21c, 0xf85f03a8, 0xb9400108)
    state_builder = b.code(0xfffffff005c28ca4, 0x3d8003e0, 0xb9401129, 0xb90013e9,
                           0xb90003e8, 0xb9000be8)
    requirements["OriginalLegacyStateRequest"].update(
        status="partial", evidence=[state_builder, state_access,
                                    b.code(0xfffffff005c2a208, 0xf85f03a8, 0x39404108)],
        note="Stock copies 20 bytes into a stack request and accesses word 0 and byte 0x10. "
             "The source initializer's full field layout and semantics need independent confirmation.")
    request_payload = b.code(0xfffffff005c12c74, 0xf94003e8, 0x91004100)
    request_pointer = b.code(0xfffffff005c1e234, 0xf9498408, 0xb9431501)
    requirements["OriginalLegacySwapRequest"].update(
        status="partial", evidence=[*sizes[REQUEST]["evidence"], request_payload, request_pointer],
        note="The stock request allocation is 2424 bytes. Its initializer uses an interior address "
             "at +0x10, and completion reads the swap ID at +0x314. The source alias and its packed fields remain open.")
    requirements["kLegacyCurrentSwap"].update(
        status="proven", stock_offset=0x1308, access_width=8,
        evidence=[request_pointer, b.code(0xfffffff005c1e75c, 0xf9498500, 0xf9400008, 0xf9401508,
                                         0xd63f0100, 0xf94013e8, 0xf909851f)],
        note="Offset of the live request pointer during stock completion. This is the stock offset "
             "for the operation at the source read site.")
    requirements["kRequestSurfaces"].update(
        status="partial", evidence=[
            b.code(0xfffffff005c24f90, 0xf85e83a8, 0x9121a108, 0xb98017e9, 0xf8697900),
            b.code(0xfffffff005c24fa0, 0xf9400008, 0xf9401508, 0xd63f0100, 0xf85e83a8,
                   0x9121a109, 0xb98017ea, 0xd2800008, 0xf82a7928),
            b.code(0xfffffff005c28550, 0xb85ec3a8, 0x71001108, 0x1a9f27e8, 0x37000088),
            b.code(0xfffffff005c28584, 0xf9498508, 0x91222108, 0xb85ec3a9, 0xf8697908),
            b.bl(0xfffffff005c1e288, 0xfffffff005c28534),
        ], note="Stock request code indexes separate pointer regions at +0x868 and +0x888. "
                "The first is released and zeroed on a submission path. The second is read "
                "by a bounds-checked per-layer lookup during completion. "
                "The array used by the source validator has no unique proven correspondence.")
    vbl_head = b.code(0xfffffff005c29948, 0xf949c108, 0xf81d83a8, 0x14000001,
                      0xf85d83a8, 0xf1000108, 0x1a9f17e8, 0x37000308)
    requirements["kLegacyVsyncClients"].update(
        status="proven", stock_offset=0x1380, access_width=8, evidence=[
            b.code(0xfffffff005c290d4, 0xd282660a, 0xaa0903e8, 0x8b0a0108, 0xb94017eb,
                   0x8b0b1108, 0xf9400508),
            vbl_head,
            b.code(0xfffffff005c29968, 0xf85d83a8, 0x91006100, 0x52800001,
                   0x910023e2, 0x528000c3, 0x52800024),
            b.bl(0xfffffff005c29980, 0xfffffff005c0c258),
            b.string(0xfffffff005c2999c, 0, 0xfffffff004f5db9f, "dropped VBL message\n"),
            b.code(0xfffffff005c299b0, 0xf85d83a8, 0xf9400108, 0xf81d83a8, 0x17ffffe6),
        ], note="The VBL async sender loads the list head at this+0x1380, tests it for null, "
                "and follows next pointers after sending. This is type 5 in the 16-byte-per-type "
                "registration array beginning at +0x1330.")
    pending_head = b.code(0xfffffff005c1deb0, 0xf85e03a8, 0xf9498908, 0xf1000108,
                          0x1a9f17e8, 0x37000c48, 0x14000001, 0xf85e03a9,
                          0xf9498928, 0xf9098528)
    requirements["pendingSwapRequest"].update(
        status="partial", evidence=[
            pending_head,
            b.code(0xfffffff005c1e0e0, 0xf9498528, 0xf9498929),
            b.string(0xfffffff005c1e110, 0, 0xfffffff004f5cdd1,
                     "%s, Something has gone wrong: fPendingSwap(%d) || (!TAILQ_EMPTY(&fSwapQueue))(%d)\n"),
        ], note="The stock clear path names fPendingSwap at +0x1308 and the queue at +0x1310. "
                "When no request is active, stock checks the queue head and transfers it to "
                "+0x1308. The separate source accessor and its selection constraints remain open.")
    requirements["activateOnlyPendingSwap"].update(
        status="partial", evidence=[
            b.code(0xfffffff005c1de98, 0xf85e03a8, 0xf9498508, 0xf1000108, 0x1a9f07e8, 0x37000d28),
            pending_head,
        ], note="Stock proves the queue-head-to-active transfer when the active field is clear. "
                "The source helper also takes the expected request and returns a boolean; "
                "the stock excerpt does not establish a matching callable contract.")
    requirements["cancelSwapsAfterTimeout"].update(
        evidence=[b.string(0xfffffff005c1faa0, 0, 0xfffffff004f5d0d8,
                           "IOMFB: swap_wait_gated blocked so cleared up swaps\n"),
                  b.dispatch(0xfffffff005c1fa70, 0xfffffff005c1fa78, LEGACY, 330),
                  b.string(0xfffffff005c1e0f4, 11, 0xfffffff004f5ce24,
                           "virtual void IOMobileFramebufferLegacy::clear_up_swap_queue_gated()")],
        note="The observed timeout call goes to the void queue-clear routine at slot 330. "
             "This does not establish the source's separate boolean hook.")
    requirements["cancelSwapsAfterTimeout"]["evidence"].append(
        b.dispatch(0xfffffff005c1fae8, 0xfffffff005c1faf0, LEGACY, 330))
    b.claim(LEGACY, 330, "clear_up_swap_queue_gated", "Both observed timeout paths dispatch to "
            "the implementation identified by the stock qualified cstring.",
            *requirements["cancelSwapsAfterTimeout"]["evidence"][1:])
    surface_init = [
        b.slot_target(LEGACY, 285, 0xfffffff005c26a10),
        b.dispatch(0xfffffff005c1b600, 0xfffffff005c1b608, LEGACY, 285),
        b.code(0xfffffff005c26a44, 0xb954590a, 0xb81d43aa, 0xb81d03a9, 0xb9545d09, 0xb81d03a9),
        b.code(0xfffffff005c26c10, 0xb85d43a1, 0xb85d03a2),
        b.bl(0xfffffff005c26c18, 0xfffffff005c20778),
        b.code(0xfffffff005c26c4c, 0xf9402be9, 0xf85d83a8, 0xf909e528),
        b.string(0xfffffff005c26c74, 10, 0xfffffff004f5d802, "create_default_fb_surface"),
        b.code(0xfffffff005c26ce4, 0xa9507bfd, 0xa94f6ffc, 0x910443ff, ABI["RET"]),
    ]
    b.claim(LEGACY, 285, "create_default_fb_surface", "Startup calls this hook with only this. "
            "It reads stored dimensions and installs the surface at this+0x13c8.", *surface_init)
    requirements["installDefaultSurface"].update(
        status="partial", evidence=surface_init,
        note="Stock slot 285 creates the default surface using stored dimensions. The source "
             "helper takes width and height and returns a boolean, so its ABI remains unverified.")
    requirements["installBootDimensions"].update(
        evidence=[surface_init[2], b.code(0xfffffff005c2bae4, 0xb9545902),
                  b.string(0xfffffff005c2bae8, 1, 0xfffffff004f5dfdb, "width"),
                  b.code(0xfffffff005c2bb08, 0xb9545d02),
                  b.string(0xfffffff005c2bb0c, 1, 0xfffffff004f5dfe1, "height")],
        note="The stored width and height inputs to the stock surface creator are identified. "
             "These loads do not identify a callable dimension setter.")
    requirements["isMainDisplay"]["note"] = (
        "No qualified primary-display predicate was tied to a stock slot. "
        "A boolean-returning target is insufficient to distinguish display identity from other flags.")
    frame_info = [
        b.slot_target(LEGACY, 293, b.pure),
        b.code(0xfffffff005c29a70, 0xf949b108, 0xf9000fe8),
        b.code(0xfffffff005c29a9c, 0xf9400fe1, 0xf85f03a2),
        b.dispatch(0xfffffff005c29aa4, 0xfffffff005c29aac, LEGACY, 293),
        b.code(0xfffffff005c29ab0, 0xb90017e0, 0xb94017e9, 0x52800008, 0x6b090108, 0x1a9f17e8),
        b.string(0xfffffff005c29acc, 0, 0xfffffff004f5dbb4, "dropped frame info message\n"),
    ]
    b.claim(LEGACY, 293, "frame_info_notification_callback", "The type-3 notification path "
            "passes a list node and payload, then checks the status before advancing the list.", *frame_info)
    requirements["doSwapInfoNotify"].update(
        evidence=frame_info + [b.string(
            0xfffffff005c21ee4, 8, 0xfffffff004f5e603,
            "void IOMobileFramebufferLegacy::record_swap_info_gated(IOMFBSwapIORequest *, IOMFBSwapCompletionState)")],
        note="The two-pointer callback at slot 293 is anchored to the stock frame-info send "
             "path. The source expects a specific swap-info blob contract that has not been "
             "proved from that call or the separate record_swap_info_gated routine.")
    requirements["native_legacy_hotplug_notify"].update(
        evidence=[b.string(0xfffffff005c29b28, 8, 0xfffffff004f5dbfa,
                           "virtual void IOMobileFramebufferLegacy::hotPlug_notify_gated(uint64_t)")],
        note="The stock cstring identifies the gated method. The source requires the separate "
             "hotPlug_notify wrapper, whose entry and forwarding contract remain unresolved.")
    gated = b.code(0xfffffff005c29b10, 0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xf81f83a0, 0xf9000be1)
    require(b.slots[LEGACY][254] == int(gated["address"], 16), "gated hot-plug entry mismatch")
    b.claim(LEGACY, 254, "hotPlug_notify_gated", "The stock function body names itself and "
            "spills the 64-bit state argument.", gated, *requirements["native_legacy_hotplug_notify"]["evidence"])
    for name, symbol in (
        ("init", "__ZN8OSObject4initEv"),
        ("free", "__ZN8OSObject4freeEv"),
        ("retain", "__ZNK8OSObject6retainEv"),
        ("release", "__ZNK8OSObject7releaseEv"),
    ):
        index, anchor = b.anchor(REQUEST, "OSObject", symbol)
        b.claim(REQUEST, index, name, "Named OSObject virtual in the request's primary inheritance prefix.", anchor)
    requirements["NATIVE_LEGACY_LEAVES"].update(
        note="The pinned source shows LEAF(n) generating opaque##n, but takes the entry list from "
             "the missing generated OriginalLegacyFramebufferABI.h. The stock pure slots do not "
             "identify entry numbers in that other build.")
    for name in ("initialized", "SwapInfoBlob", "primary_base_alignment", "zero_initialized_OSObject_allocation"):
        requirements[name]["note"] = "Source-side layout or allocation assumption with no qualified stock evidence."
    for name, access in {
        "kLegacyCurrentSwap": "Read the active swap pointer during completion",
        "kLegacySwapInfoHeld": "Read a 16-bit notification hold flag",
        "kLegacySwapInfoTime": "Read a 64-bit completion timestamp",
        "kLegacyVsyncClients": "Read a pointer and test whether the notification client queue is empty",
        "kNotifyAsyncReference": "Pass the embedded async reference to IOUserClient",
        "kNotifyLastTime": "Read and update the 64-bit previous notification time",
        "kNotifyMask": "Read and update the 32-bit notification mask",
        "kRequestDims": "Read two 32-bit dimensions",
        "kRequestDropReasons": "Read a 32-bit drop reason",
        "kRequestMasks": "Read updated, disabled and background as three adjacent 32-bit words",
        "kRequestOptions": "Require three adjacent 32-bit option words to be zero",
        "kRequestRect0": "Read four 32-bit coordinates for the first rectangle",
        "kRequestRect1": "Read four 32-bit coordinates for the second rectangle",
        "kRequestSurfaces": "Read the first or all four OSObject pointers",
        "kRequestSwapInfoA": "Read an eight-byte completion word",
        "kRequestSwapInfoB": "Read a four-byte completion word",
    }.items():
        requirements[name]["source_access"] = access
    return {
        "class_layouts": sizes, "legacy_parent_constructor_call": ctor,
        "other_stock_layout_observations": {
            "user_client_display_pointer": {"offset": 0xd8, "width": 8,
                "evidence": [b.code(0xfffffff005c0d31c, 0xf9406d00, 0xf9400008, 0xf942d908, 0xd63f0100)]},
            "swap_request_subobject_address": {"offset": 0x10, "evidence": [request_payload]},
        },
    }


def generate(kernelcache, *, abi_path=ABI["REPORT"], source=ROOT / ABI["SOURCE"]):
    raw = kernelcache.read_bytes()
    digest = sha256(raw)
    require(digest == PINNED_SHA256,
            f"kernelcache SHA-256 mismatch: expected {PINNED_SHA256}, got {digest}")
    abi_raw = abi_path.read_bytes()
    abi_digest = sha256(abi_raw)
    require(abi_digest == ABI_SHA256,
            f"ABI report SHA-256 mismatch: expected {ABI_SHA256}, got {abi_digest}")
    abi = json.loads(abi_raw)
    require(abi["kernelcache"]["sha256"] == digest and abi["kernelcache"]["size"] == len(raw),
            "ABI report refers to a different kernelcache")
    contract = abi["source_contract"]
    source_raw = source.read_bytes()
    require(sha256(source_raw) == contract["sha256"], "driver source differs from the pinned ABI report")
    source_lines = source_raw.decode().splitlines()
    requirements = source_requirements(contract, source_lines)
    binary = BinaryEvidence(raw, abi)
    dispatch_table = map_methods(binary, requirements)
    layouts = map_layout_and_gaps(binary, requirements)
    mobile_abi = map_mobile_display(binary, layouts["class_layouts"], dispatch_table)
    tables = binary.vtables()

    statuses = Counter(row["status"] for row in requirements.values())
    summary = {
        "total_required": len(requirements),
        **{key: statuses[key] for key in ("proven", "partial", "unrecovered")},
        "required_count_scope": "Distinct audited source requirements across all conditional builds. "
                                "Repeated calls share a row. The unavailable leaf expansion counts as one unresolved requirement.",
        "pure_virtual_slots": {name: len(tables[name]["diff"]["pure_virtual_slots"]) for name in CLASSES},
        "changed_slots_vs_parent": {name: len(tables[name]["diff"]["changed_slots"]) for name in CLASSES},
        "added_slots_vs_parent": {name: tables[name]["diff"]["added"] for name in CLASSES},
    }
    return {
        "schema_version": 1, "kernelcache": abi["kernelcache"],
        "abi_report": {"path": ABI["REPORT"].relative_to(ROOT).as_posix(), "sha256": abi_digest},
        "source": {"path": contract["path"], "sha256": contract["sha256"],
                   "configuration_macros": contract["configuration_macros"],
                   "scope": "Includes both sides of conditional branches in the listed display classes "
                            "and inherited IOKit dependencies. Calls on independent objects and "
                            "local scanout helpers are outside the display-family ABI."},
        "static_abi_qualified": False, "status": "archive_blocked",
        "compatibility": {
            "legacy_reference_header": "OriginalLegacyFramebufferABI.h",
            "reference_builds": "iOS 17/27", "reference_sizeof": 6304, "reference_slots": 358,
            "stock_sizeof": tables[LEGACY]["sizeof"], "stock_slots": tables[LEGACY]["vtable_slot_count"],
            "note": "The iOS 17/27 declaration assumes a 6304-byte base and 358 virtual entries. "
                    "20H392 has a 5728-byte base and 338 entries. Using the earlier declaration "
                    "would place derived members using the wrong base extent and dispatch through "
                    "unverified indices and signatures. Request and notification layouts also need "
                    "their own stock evidence.",
        },
        "inheritance_chain": ["IOService", FRAMEBUFFER, SERVICE, LEGACY],
        "kernel_base_anchors": binary.bases,
        "pure_virtual_anchor": direct_symbol(binary, "___cxa_pure_virtual"),
        "vtables": tables, "external_method_dispatch": dispatch_table, "layout": layouts,
        "native_mobile_display_abi": mobile_abi,
        "requirements": requirements,
        "native_legacy_leaves": {"status": "unrecovered", "source_line": 1224,
                                 "entries": None, "entry_count": None,
                                 "guard_template": "opaque##n() forwards n, this and its return address",
                                 "guard_template_line": 1223,
                                 "definition_expected_in": contract["header"]},
        "summary": summary,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", type=Path, default=ABI["STOCK"])
    parser.add_argument("--output", type=Path, default=REPORT)
    args = parser.parse_args(argv)
    try:
        result = generate(args.kernelcache)
        args.output.write_bytes(report_bytes(result))
    except (KeyError, OSError, ValueError, struct.error) as error:
        parser.exit(1, f"Legacy vtable mapping failed: {error}\n")
    print(f"{args.output} ({result['status']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
