#!/usr/bin/env python3
"""Extract and verify iOS 16.7.16 (20H392) IOBlockStorageDevice bindings.

Clean-room Mach-O + prelink-plan extractor (pure Python stdlib). Inspects the
prelinked com.apple.iokit.IOStorageFamily kext inside kernel.macho using
kernel.json extents — never reading duplicate __kernel__ copies emitted by
Stage 1B's libSourceStorage.a — so Stage 3 can drop libSourceStorage.a and link
RamBlock / NativeUfs directly against Apple's unchanged IOStorageFamily kext.

Fails loudly on any missing, ambiguous, or mismatched symbol, vtable slot,
metaclass property, destructor forwarding, or machine-code stub.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19

EXPECTED_SLIDE = -0x1000000
EXPECTED_STORAGE_MODULE = "com.apple.iokit.IOStorageFamily"
EXPECTED_CLASS_NAME = "IOBlockStorageDevice"
EXPECTED_CLASS_SIZE = 0x90
EXPECTED_METHOD_SLOTS = 190
EXPECTED_PURE_VIRTUAL_SLOTS = (
    168, 169, 170, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 184,
)
EXPECTED_OWNED_SLOTS = (
    0, 1, 7, 21, 33, 44, 171, 182, 183, 185, 186, 187, 188, 189,
)

# Exact 20H392 / Darwin 22 IOBlockStorageDevice owned virtual methods.
OWNED_SLOT_NAMES: dict[int, str] = {
    0: "__ZN20IOBlockStorageDeviceD1Ev",
    1: "__ZN20IOBlockStorageDeviceD0Ev",
    7: "__ZNK20IOBlockStorageDevice12getMetaClassEv",
    21: "__ZN20IOBlockStorageDevice4initEP12OSDictionary",
    33: "__ZNK20IOBlockStorageDevice11getPropertyEPK8OSSymbol",
    44: "__ZN20IOBlockStorageDevice13setPropertiesEP8OSObject",
    171: "__ZN20IOBlockStorageDevice18doSynchronizeCacheEv",
    182: "__ZN20IOBlockStorageDevice18getWriteCacheStateEPb",
    183: "__ZN20IOBlockStorageDevice18setWriteCacheStateEb",
    185: "__ZN20IOBlockStorageDevice11requestIdleEv",
    186: "__ZN20IOBlockStorageDevice7doUnmapEP26IOBlockStorageDeviceExtentjj",
    187: "__ZN20IOBlockStorageDevice13doSetPriorityEP26IOBlockStorageDeviceExtentjh",
    188: "__ZN20IOBlockStorageDevice13doSynchronizeEyyj",
    189: "__ZN20IOBlockStorageDevice20doGetProvisionStatusEyyPjP35IOBlockStorageProvisionDeviceExtenty",
}

# The 7 tail optional IOBlockStorageDevice methods paired with the 4 structural
# symbols (vtable, gMetaClass, C2, D2) form the 11-binding core contract.
CORE_7_METHOD_SLOTS = (182, 183, 185, 186, 187, 188, 189)
UNSUPPORTED_STUB_SLOTS = (171, 182, 183, 185, 186, 187, 189)

# IOStorageFamily kernel target classes whose vtables must not live in __kernel__.
IOSTORAGE_CLASSES = (
    "IOAppleLabelScheme",
    "IOApplePartitionScheme",
    "IOBlockStorageDevice",
    "IOBlockStorageDriver",
    "IOFDiskPartitionScheme",
    "IOFilterScheme",
    "IOGUIDPartitionScheme",
    "IOMedia",
    "IOMediaBSDClient",
    "IOPartitionScheme",
    "IORequest",
    "IORequestsPool",
    "IOStorage",
)

# ARM64 instruction encodings checked strictly.
BRK_1 = 0xD4200020
RET = 0xD65F03C0
# mov w0, #0x2c7 ; movk w0, #0xe000, lsl #16 ; ret  (return kIOReturnUnsupported)
IORETURN_UNSUPPORTED_STUB = (0x528058E0, 0x72BC0000, 0xD65F03C0)
# ldr x8, [x0] ; ldr x1, [x8, #0x558] ; br x1  (slot 171 * 8 == 0x558)
DOSYNC_TRAMPOLINE_SLOT171 = (0xF9400008, 0xF942AD01, 0xD61F0020)

EXPECTED_20H392_STORAGE_SHA256 = "830f554645f75cb8dedf8236da6c6664fb011614c45c71fb8137eed849872cae"


class ExtractionError(ValueError):
    """Raised when the Mach-O or prelink contract cannot be uniquely verified."""


@dataclass(frozen=True)
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


class MachOImage:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 32:
            raise ExtractionError("Mach-O header truncated")
        magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from("<8I", data, 0)
        if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64 or filetype != MH_EXECUTE:
            raise ExtractionError(
                f"expected arm64 MH_EXECUTE Mach-O, got magic={magic:#x} cpu={cputype:#x} type={filetype}"
            )
        if 32 + sizeofcmds > len(data):
            raise ExtractionError("Mach-O load commands exceed file size")

        self.segments: list[Segment] = []
        symtab: tuple[int, int, int, int] | None = None
        off = 32
        for _ in range(ncmds):
            if off + 8 > 32 + sizeofcmds:
                raise ExtractionError("truncated load command")
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
                raise ExtractionError("malformed load command size")
            if cmd == LC_SEGMENT_64:
                if cmdsize < 72:
                    raise ExtractionError("truncated LC_SEGMENT_64")
                name = data[off + 8:off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
                self.segments.append(Segment(name, vmaddr, vmsize, fileoff, filesize))
            elif cmd == LC_SYMTAB:
                if cmdsize < 24:
                    raise ExtractionError("truncated LC_SYMTAB")
                if symtab is not None:
                    raise ExtractionError("multiple LC_SYMTAB commands")
                symtab = struct.unpack_from("<4I", data, off + 8)
            off += cmdsize
        if symtab is None:
            raise ExtractionError("missing LC_SYMTAB")

        symoff, nsyms, stroff, strsize = symtab
        if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
            raise ExtractionError("LC_SYMTAB tables exceed file size")

        self.exports_by_va: dict[int, list[str]] = {}
        self.va_by_name: dict[str, list[int]] = {}
        for i in range(nsyms):
            strx, n_type, _sect, _desc, value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
            # Defined, non-STAB N_SECT symbols only.
            if (n_type & 0xE0) != 0 or (n_type & 0x0E) != 0x0E:
                continue
            if strx >= strsize:
                raise ExtractionError(f"symbol {i} string offset out of bounds")
            end = data.find(b"\0", stroff + strx, stroff + strsize)
            if end < 0:
                raise ExtractionError(f"unterminated symbol string at index {i}")
            name = data[stroff + strx:end].decode("ascii", "replace")
            self.exports_by_va.setdefault(value, []).append(name)
            self.va_by_name.setdefault(name, []).append(value)

    def unique_symbol(self, name: str) -> int:
        addrs = sorted(set(self.va_by_name.get(name, [])))
        if len(addrs) != 1:
            raise ExtractionError(f"expected exactly 1 kernel symbol {name}, found {len(addrs)}: {[hex(a) for a in addrs]}")
        return addrs[0]

    def read_va(self, va: int, length: int) -> bytes:
        hits = [
            seg for seg in self.segments
            if seg.vmaddr <= va and va + length <= seg.vmaddr + seg.filesize
        ]
        if len(hits) != 1:
            raise ExtractionError(f"VA {va:#x}+{length:#x} maps to {len(hits)} backed segments")
        seg = hits[0]
        off = seg.fileoff + (va - seg.vmaddr)
        return self.data[off:off + length]

    def read_cstr_va(self, va: int, max_len: int = 128) -> bytes:
        hits = [
            seg for seg in self.segments
            if seg.vmaddr <= va and va < seg.vmaddr + seg.filesize
        ]
        if len(hits) != 1:
            raise ExtractionError(f"string VA {va:#x} maps to {len(hits)} backed segments")
        seg = hits[0]
        start = seg.fileoff + (va - seg.vmaddr)
        limit = min(seg.fileoff + seg.filesize, start + max_len)
        end = self.data.find(b"\0", start, limit)
        if end < 0:
            raise ExtractionError(f"unterminated string at VA {va:#x}")
        return self.data[start:end]


def rel_branch(pc: int, insn: int) -> int:
    imm = insn & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return pc + imm * 4


def adrp_target(pc: int, insn: int) -> int:
    if (insn & 0x9F000000) != 0x90000000:
        raise ExtractionError(f"expected adrp at {pc:#x}, got {insn:#x}")
    imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
    if imm & 0x100000:
        imm -= 0x200000
    return (pc & ~0xFFF) + imm * 0x1000


def adrp_add(pc: int, insn_adrp: int, insn_add: int) -> int | None:
    if (insn_adrp & 0x9F000000) != 0x90000000 or (insn_add & 0xFF800000) != 0x91000000:
        return None
    rd = insn_adrp & 0x1F
    rn = (insn_add >> 5) & 0x1F
    if rd != rn:
        return None
    if (insn_add >> 22) & 1:
        return None  # unexpected LSL #12
    return adrp_target(pc, insn_adrp) + ((insn_add >> 10) & 0xFFF)


def adrp_ldr64(pc: int, insn_adrp: int, insn_ldr: int) -> int | None:
    if (insn_adrp & 0x9F000000) != 0x90000000 or (insn_ldr & 0xFFC00000) != 0xF9400000:
        return None
    rd = insn_adrp & 0x1F
    rn = (insn_ldr >> 5) & 0x1F
    if rd != rn:
        return None
    return adrp_target(pc, insn_adrp) + ((insn_ldr >> 10) & 0xFFF) * 8


def thunk_targets(img: MachOImage, addr: int) -> list[str]:
    try:
        a, load, br = struct.unpack("<3I", img.read_va(addr, 12))
    except ExtractionError:
        return []
    if (a & 0x9F00001F) != 0x90000010 or (load & 0xFFC003FF) != 0xF9400210 or br != 0xD61F0200:
        return []
    slot = adrp_ldr64(addr, a, load)
    if slot is None:
        return []
    target = struct.unpack("<Q", img.read_va(slot, 8))[0]
    return img.exports_by_va.get(target, [])


def detect_source_storage_duplicates(img: MachOImage, storage_extents: list[dict[str, Any]]) -> list[str]:
    def in_storage(va: int) -> bool:
        return any(e["va"] <= va < e["va"] + e["size"] for e in storage_extents)

    dups: list[str] = []
    for cls in IOSTORAGE_CLASSES:
        vtable_sym = f"__ZTV{len(cls)}{cls}"
        addrs = [a for a in set(img.va_by_name.get(vtable_sym, [])) if not in_storage(a)]
        if addrs:
            dups.append(f"{cls} ({vtable_sym}@{','.join(hex(a) for a in sorted(addrs))})")
    return dups


def extract_bindings(
    kernel_path: Path,
    plan_path: Path,
    *,
    expected_slide: int = EXPECTED_SLIDE,
    expected_storage_sha256: str | None = EXPECTED_20H392_STORAGE_SHA256,
) -> dict[str, Any]:
    kernel_bytes = kernel_path.read_bytes()
    kernel_sha256 = hashlib.sha256(kernel_bytes).hexdigest()
    plan = json.loads(plan_path.read_text())

    if plan.get("candidate_sha256") != kernel_sha256:
        raise ExtractionError(
            f"{kernel_path}: sha256 {kernel_sha256} != plan candidate_sha256 {plan.get('candidate_sha256')}"
        )
    if plan.get("slide") != expected_slide:
        raise ExtractionError(f"expected prelink slide {expected_slide:#x}, got {plan.get('slide')}")

    storage_sha256 = plan.get("original_executable_sha256", {}).get(EXPECTED_STORAGE_MODULE)
    if not storage_sha256:
        raise ExtractionError(f"plan missing original_executable_sha256[{EXPECTED_STORAGE_MODULE!r}]")
    if expected_storage_sha256 is not None and storage_sha256 != expected_storage_sha256:
        raise ExtractionError(
            f"{EXPECTED_STORAGE_MODULE} executable sha256 {storage_sha256} != pinned {expected_storage_sha256}"
        )

    storage_extents = [e for e in plan.get("extents", []) if e.get("module") == EXPECTED_STORAGE_MODULE]
    text_extents = [e for e in storage_extents if e.get("segment") == "__TEXT_EXEC"]
    const_extents = [e for e in storage_extents if e.get("segment") == "__DATA_CONST"]
    if len(text_extents) != 1 or len(const_extents) != 1:
        raise ExtractionError(
            f"expected unique __TEXT_EXEC and __DATA_CONST extents for {EXPECTED_STORAGE_MODULE}"
        )
    text_va, text_size = text_extents[0]["va"], text_extents[0]["size"]
    const_va, const_size = const_extents[0]["va"], const_extents[0]["size"]

    img = MachOImage(kernel_bytes)
    ioservice_c2 = img.unique_symbol("__ZN9IOServiceC2EPK11OSMetaClass")
    ioservice_d2 = img.unique_symbol("__ZN9IOServiceD2Ev")
    ioservice_meta = img.unique_symbol("__ZN9IOService10gMetaClassE")
    pure_virtual = img.unique_symbol("___cxa_pure_virtual")

    # Find every constructor in IOStorageFamily.__TEXT_EXEC that forwards to IOService::C2.
    text_blob = img.read_va(text_va, text_size)
    ctor_candidates: list[tuple[int, int]] = []
    for off in range(0, len(text_blob) - 32, 4):
        w = struct.unpack_from("<8I", text_blob, off)
        if (
            w[:2] != (0xA9BF7BFD, 0x910003FD)
            or (w[2] & 0xFC000000) != 0x94000000
            or (w[3] & 0x9F00001F) != 0x90000008
            or (w[4] & 0xFFC003FF) != 0x91000108
            or w[5:] != (0xF9000008, 0xA8C17BFD, RET)
        ):
            continue
        addr = text_va + off
        if "__ZN9IOServiceC2EPK11OSMetaClass" not in thunk_targets(img, rel_branch(addr + 8, w[2])):
            continue
        vt_plus16 = adrp_add(addr + 12, w[3], w[4])
        if vt_plus16 is None:
            continue
        vt = vt_plus16 - 16
        if const_va <= vt < const_va + const_size:
            ctor_candidates.append((addr, vt))

    # Index MetaClass::MetaClass() calls inside IOStorageFamily.__TEXT_EXEC.
    meta_inits: dict[int, list[tuple[int, bytes, int, int]]] = {}
    for off in range(0, len(text_blob) - 32, 4):
        w = struct.unpack_from("<8I", text_blob, off)
        pc = text_va + off
        if (w[0] & 0x1F) != 0 or (w[2] & 0x1F) != 1 or (w[4] & 0x1F) != 2:
            continue
        meta_addr = adrp_add(pc, w[0], w[1])
        name_addr = adrp_add(pc + 8, w[2], w[3])
        super_slot = adrp_ldr64(pc + 16, w[4], w[5])
        if meta_addr is None or name_addr is None or super_slot is None:
            continue
        if (w[6] & 0xFFE0001F) != 0x52800003 or (w[7] & 0xFC000000) != 0x94000000:
            continue
        class_size = (w[6] >> 5) & 0xFFFF
        try:
            cname = img.read_cstr_va(name_addr, 64)
            super_val = struct.unpack("<Q", img.read_va(super_slot, 8))[0]
        except ExtractionError:
            continue
        meta_inits.setdefault(meta_addr, []).append((pc, cname, super_val, class_size))

    # Select the unique candidate whose metaclass constructor registers IOBlockStorageDevice.
    matched: list[tuple[int, int, int, int]] = []
    for ctor, vt in ctor_candidates:
        hdr = img.read_va(vt, 16)
        if hdr != bytes(16):
            continue
        gmc = struct.unpack("<Q", img.read_va(vt + 16 + 7 * 8, 8))[0]
        if not (text_va <= gmc < text_va + text_size):
            continue
        a, add, ret = struct.unpack("<3I", img.read_va(gmc, 12))
        if (a & 0x1F) != 0 or ret != RET:
            continue
        meta_addr = adrp_add(gmc, a, add)
        if meta_addr is None:
            continue
        inits = meta_inits.get(meta_addr, [])
        named = [item for item in inits if item[1] == EXPECTED_CLASS_NAME.encode("ascii")]
        if named:
            if len(named) != 1:
                raise ExtractionError(f"ambiguous MetaClass::MetaClass() for {EXPECTED_CLASS_NAME}")
            _pc, _cname, super_val, class_size = named[0]
            matched.append((ctor, vt, meta_addr, class_size))
            if super_val != ioservice_meta:
                raise ExtractionError(
                    f"{EXPECTED_CLASS_NAME} superClassLink {super_val:#x} != IOService::gMetaClass {ioservice_meta:#x}"
                )

    if len(matched) != 1:
        raise ExtractionError(
            f"expected exactly 1 {EXPECTED_CLASS_NAME} candidate in {EXPECTED_STORAGE_MODULE}, found {len(matched)}"
        )
    ctor_va, vtable_va, meta_va, class_size = matched[0]
    if class_size != EXPECTED_CLASS_SIZE:
        raise ExtractionError(f"{EXPECTED_CLASS_NAME} classSize {class_size:#x} != expected {EXPECTED_CLASS_SIZE:#x}")

    # Verify vtable shape: exactly 190 slots followed by zero sentinel.
    if vtable_va + 16 + (EXPECTED_METHOD_SLOTS + 1) * 8 > const_va + const_size:
        raise ExtractionError("vtable extends past IOStorageFamily.__DATA_CONST")
    pointers = struct.unpack(f"<{EXPECTED_METHOD_SLOTS}Q", img.read_va(vtable_va + 16, EXPECTED_METHOD_SLOTS * 8))
    sentinel = struct.unpack("<Q", img.read_va(vtable_va + 16 + EXPECTED_METHOD_SLOTS * 8, 8))[0]
    if sentinel != 0:
        raise ExtractionError(f"expected zero sentinel after slot {EXPECTED_METHOD_SLOTS - 1}, got {sentinel:#x}")

    # Verify D1/D0 abstract traps and D2 forwarding to IOService::~IOService().
    for trap_slot in (0, 1):
        insn = struct.unpack("<I", img.read_va(pointers[trap_slot], 4))[0]
        if insn != BRK_1:
            raise ExtractionError(f"slot {trap_slot} is not brk #0x1 (got {insn:#x})")
    d2_va = pointers[0] - 4
    d2_insn = struct.unpack("<I", img.read_va(d2_va, 4))[0]
    if (d2_insn & 0xFC000000) != 0x14000000:
        raise ExtractionError(f"D2 at {d2_va:#x} is not an unconditional branch ({d2_insn:#x})")
    if "__ZN9IOServiceD2Ev" not in thunk_targets(img, rel_branch(d2_va, d2_insn)):
        raise ExtractionError(f"D2 at {d2_va:#x} does not forward to IOService::D2")

    # Classify and verify all 190 slots strictly.
    owned_slots: list[int] = []
    pure_slots: list[int] = []
    inherited_slots: list[int] = []
    methods: list[dict[str, Any]] = []
    for slot, ptr in enumerate(pointers):
        in_own = text_va <= ptr < text_va + text_size
        knames = sorted(set(img.exports_by_va.get(ptr, [])))
        if in_own:
            owned_slots.append(slot)
            if slot not in OWNED_SLOT_NAMES:
                raise ExtractionError(f"unexpected owned slot {slot} at {ptr:#x}")
            kind = "trapping_abstract" if slot in (0, 1) else "owned"
            ref_name = OWNED_SLOT_NAMES[slot]
        elif ptr == pure_virtual:
            pure_slots.append(slot)
            kind = "pure_virtual"
            ref_name = "___cxa_pure_virtual"
        elif knames:
            inherited_slots.append(slot)
            kind = "inherited_kernel"
            ref_name = knames[0]
        else:
            raise ExtractionError(f"slot {slot} ({ptr:#x}) is neither owned nor a defined kernel export")
        methods.append({
            "slot": slot,
            "kind": kind,
            "reference_name": ref_name,
            "candidate_target": hex(ptr),
            "kernel_names": [] if in_own else knames,
        })

    if tuple(owned_slots) != EXPECTED_OWNED_SLOTS:
        raise ExtractionError(f"owned slots {owned_slots} != expected {list(EXPECTED_OWNED_SLOTS)}")
    if tuple(pure_slots) != EXPECTED_PURE_VIRTUAL_SLOTS:
        raise ExtractionError(f"pure virtual slots {pure_slots} != expected {list(EXPECTED_PURE_VIRTUAL_SLOTS)}")
    if len(inherited_slots) != 162:
        raise ExtractionError(f"expected 162 inherited kernel methods, got {len(inherited_slots)}")

    # Verify exact machine-code behavior of leaf owned stubs and slot 188 trampoline.
    for slot in UNSUPPORTED_STUB_SLOTS:
        stub = struct.unpack("<3I", img.read_va(pointers[slot], 12))
        if stub != IORETURN_UNSUPPORTED_STUB:
            raise ExtractionError(f"slot {slot} ({OWNED_SLOT_NAMES[slot]}) is not kIOReturnUnsupported stub: {stub}")
    tramp = struct.unpack("<3I", img.read_va(pointers[188], 12))
    if tramp != DOSYNC_TRAMPOLINE_SLOT171:
        raise ExtractionError(f"slot 188 (doSynchronize) does not tail-call slot 171: {tramp}")

    structural = {
        "__ZTV20IOBlockStorageDevice": vtable_va,
        "__ZN20IOBlockStorageDevice10gMetaClassE": meta_va,
        "__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass": ctor_va,
        "__ZN20IOBlockStorageDeviceD2Ev": d2_va,
    }
    core_11 = dict(structural)
    for slot in CORE_7_METHOD_SLOTS:
        core_11[OWNED_SLOT_NAMES[slot]] = pointers[slot]
    all_bindable = dict(structural)
    for slot in EXPECTED_OWNED_SLOTS:
        if slot not in (0, 1):
            all_bindable[OWNED_SLOT_NAMES[slot]] = pointers[slot]

    duplicates = detect_source_storage_duplicates(img, storage_extents)

    return {
        "os_build": "20H392",
        "os_version": "16.7.16",
        "module": EXPECTED_STORAGE_MODULE,
        "candidate_sha256": kernel_sha256,
        "original_kernelcache_sha256": plan.get("original_sha256"),
        "original_executable_sha256": storage_sha256,
        "slide": expected_slide,
        "storage_text_exec": {"va": hex(text_va), "size": hex(text_size)},
        "storage_data_const": {"va": hex(const_va), "size": hex(const_size)},
        "method_slots": EXPECTED_METHOD_SLOTS,
        "kernel_bindings": len(inherited_slots) + len(pure_slots),
        "inherited_kernel_methods": len(inherited_slots),
        "pure_virtual_slots": len(pure_slots),
        "owned_slots_count": len(owned_slots),
        "vtable": hex(vtable_va),
        "original_metaclass": hex(meta_va),
        "original_protected_constructor": hex(ctor_va),
        "original_base_destructor": hex(d2_va),
        "source_ioservice_c2": hex(ioservice_c2),
        "source_ioservice_d2": hex(ioservice_d2),
        "source_ioservice_metaclass": hex(ioservice_meta),
        "class_size": class_size,
        "abstract_complete_destructors_trap": True,
        "excluded_trapping_destructors": {
            OWNED_SLOT_NAMES[0]: hex(pointers[0]),
            OWNED_SLOT_NAMES[1]: hex(pointers[1]),
        },
        "core_11_bindings": {k: hex(v) for k, v in sorted(core_11.items())},
        "all_bindable_16_symbols": {k: hex(v) for k, v in sorted(all_bindable.items())},
        "lib_source_storage_duplicates": duplicates,
        "original_code_modified": False,
        "methods": methods,
    }


def render_header(report: dict[str, Any]) -> str:
    lines = [
        "/* Auto-generated by scripts/extract-20h392-storage-bindings.py — DO NOT EDIT. */",
        "#ifndef SAGIT_20H392_STORAGE_BINDINGS_H",
        "#define SAGIT_20H392_STORAGE_BINDINGS_H",
        "",
        f"/* OS: iOS {report['os_version']} ({report['os_build']}), module: {report['module']} */",
        f"/* candidate_sha256: {report['candidate_sha256']} */",
        f"/* original_executable_sha256: {report['original_executable_sha256']} */",
        f"/* slide: {report['slide']:#x} */",
        "",
        f"#define SAGIT_20H392_IOBSD_CLASS_SIZE             {report['class_size']:#x}U",
        f"#define SAGIT_20H392_IOBSD_VTABLE_SLOTS           {report['method_slots']}U",
        f"#define SAGIT_20H392_IOBSD_KERNEL_BINDINGS        {report['kernel_bindings']}U",
        f"#define SAGIT_20H392_IOBSD_PURE_VIRTUAL_SLOTS     {report['pure_virtual_slots']}U",
        f"#define SAGIT_20H392_IOBSD_OWNED_SLOTS            {report['owned_slots_count']}U",
        "",
        "/* Core 11 slid bindings (4 structural + 7 optional tail methods). */",
        "/* NEVER bind abstract D1/D0 destructors (they execute brk #0x1). */",
    ]
    core_macros = {
        "__ZTV20IOBlockStorageDevice": "SAGIT_20H392_IOBSD_VTABLE_VA",
        "__ZN20IOBlockStorageDevice10gMetaClassE": "SAGIT_20H392_IOBSD_METACLASS_VA",
        "__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass": "SAGIT_20H392_IOBSD_CTOR_C2_VA",
        "__ZN20IOBlockStorageDeviceD2Ev": "SAGIT_20H392_IOBSD_DTOR_D2_VA",
        "__ZN20IOBlockStorageDevice18getWriteCacheStateEPb": "SAGIT_20H392_IOBSD_GET_WRITE_CACHE_STATE_VA",
        "__ZN20IOBlockStorageDevice18setWriteCacheStateEb": "SAGIT_20H392_IOBSD_SET_WRITE_CACHE_STATE_VA",
        "__ZN20IOBlockStorageDevice11requestIdleEv": "SAGIT_20H392_IOBSD_REQUEST_IDLE_VA",
        "__ZN20IOBlockStorageDevice7doUnmapEP26IOBlockStorageDeviceExtentjj": "SAGIT_20H392_IOBSD_DO_UNMAP_VA",
        "__ZN20IOBlockStorageDevice13doSetPriorityEP26IOBlockStorageDeviceExtentjh": "SAGIT_20H392_IOBSD_DO_SET_PRIORITY_VA",
        "__ZN20IOBlockStorageDevice13doSynchronizeEyyj": "SAGIT_20H392_IOBSD_DO_SYNCHRONIZE_VA",
        "__ZN20IOBlockStorageDevice20doGetProvisionStatusEyyPjP35IOBlockStorageProvisionDeviceExtenty": "SAGIT_20H392_IOBSD_DO_GET_PROVISION_STATUS_VA",
    }
    for sym, macro in core_macros.items():
        val = report["core_11_bindings"][sym]
        lines.append(f"#define {macro:<50s} {val}ULL /* {sym} */")
    lines += [
        "",
        "/* Additional non-trapping owned methods (bind only if subclass leaves undefined). */",
    ]
    extra_macros = {
        "__ZNK20IOBlockStorageDevice12getMetaClassEv": "SAGIT_20H392_IOBSD_GET_METACLASS_VA",
        "__ZN20IOBlockStorageDevice4initEP12OSDictionary": "SAGIT_20H392_IOBSD_INIT_VA",
        "__ZNK20IOBlockStorageDevice11getPropertyEPK8OSSymbol": "SAGIT_20H392_IOBSD_GET_PROPERTY_VA",
        "__ZN20IOBlockStorageDevice13setPropertiesEP8OSObject": "SAGIT_20H392_IOBSD_SET_PROPERTIES_VA",
        "__ZN20IOBlockStorageDevice18doSynchronizeCacheEv": "SAGIT_20H392_IOBSD_DO_SYNCHRONIZE_CACHE_VA",
    }
    for sym, macro in extra_macros.items():
        val = report["all_bindable_16_symbols"][sym]
        lines.append(f"#define {macro:<50s} {val}ULL /* {sym} */")
    lines += ["", "#endif /* SAGIT_20H392_STORAGE_BINDINGS_H */", ""]
    return "\n".join(lines)


def render_asm(bindings: dict[str, str]) -> str:
    return "".join(f".globl {name}\n.set {name}, {value}\n" for name, value in sorted(bindings.items()))


def default_plan_path(kernel_path: Path) -> Path:
    if kernel_path.suffix == ".macho":
        return kernel_path.with_suffix(".json")
    return kernel_path.with_name(kernel_path.name + ".json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kernel", type=Path, required=True, help="Prelinked kernel.macho")
    parser.add_argument("--plan", type=Path, help="Prelink plan JSON (default: <kernel>.json)")
    parser.add_argument("--compare-kernel", type=Path, help="Optional second kernel.macho to cross-check identical bindings")
    parser.add_argument("--compare-plan", type=Path, help="Prelink plan JSON for --compare-kernel")
    parser.add_argument("--expected-slide", type=lambda s: int(s, 0), default=EXPECTED_SLIDE)
    parser.add_argument("--no-pin-sha256", action="store_true", help="Do not enforce pinned 20H392 IOStorageFamily executable SHA-256")
    parser.add_argument("--fail-on-source-storage", action="store_true", help="Exit non-zero if libSourceStorage.a duplicates are present in __kernel__")
    parser.add_argument("--json-out", type=Path, help="Write deterministic JSON binding report")
    parser.add_argument("--header-out", type=Path, help="Write deterministic C header summary")
    parser.add_argument("--asm-out", type=Path, help="Write .S alias file for non-trapping bindings")
    parser.add_argument("--asm-subset", choices=("core11", "all16"), default="core11")
    args = parser.parse_args(argv)

    plan_path = args.plan or default_plan_path(args.kernel)
    pinned = None if args.no_pin_sha256 else EXPECTED_20H392_STORAGE_SHA256
    report = extract_bindings(
        args.kernel,
        plan_path,
        expected_slide=args.expected_slide,
        expected_storage_sha256=pinned,
    )

    if args.compare_kernel:
        cmp_plan = args.compare_plan or default_plan_path(args.compare_kernel)
        cmp_report = extract_bindings(
            args.compare_kernel,
            cmp_plan,
            expected_slide=args.expected_slide,
            expected_storage_sha256=pinned,
        )
        if report["all_bindable_16_symbols"] != cmp_report["all_bindable_16_symbols"]:
            raise ExtractionError("IOBlockStorageDevice bindings differ between --kernel and --compare-kernel")
        if report["original_executable_sha256"] != cmp_report["original_executable_sha256"]:
            raise ExtractionError("IOStorageFamily executable SHA-256 differs between kernels")
        report["compared_candidate_sha256"] = cmp_report["candidate_sha256"]
        report["compare_match"] = True

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.header_out:
        args.header_out.parent.mkdir(parents=True, exist_ok=True)
        args.header_out.write_text(render_header(report))
    if args.asm_out:
        args.asm_out.parent.mkdir(parents=True, exist_ok=True)
        chosen = report["core_11_bindings"] if args.asm_subset == "core11" else report["all_bindable_16_symbols"]
        args.asm_out.write_text(render_asm(chosen))

    print(
        f"PASS: {report['module']} 20H392 IOBlockStorageDevice "
        f"slots={report['method_slots']} (inherited={report['inherited_kernel_methods']}, "
        f"pure={report['pure_virtual_slots']}, owned={report['owned_slots_count']}) "
        f"vtable={report['vtable']} meta={report['original_metaclass']} "
        f"C2={report['original_protected_constructor']} D2={report['original_base_destructor']} "
        f"libSourceStorage_dups={len(report['lib_source_storage_duplicates'])}"
    )
    if report["lib_source_storage_duplicates"]:
        print(
            "WARNING: __kernel__ still contains libSourceStorage.a duplicate class vtables: "
            + ", ".join(report["lib_source_storage_duplicates"]),
            file=sys.stderr,
        )
        if args.fail_on_source_storage:
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ExtractionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
