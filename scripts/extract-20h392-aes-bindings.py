#!/usr/bin/env python3
"""Extract and verify iOS 16.7.16 (20H392) IOAESAccelerator bindings.

Clean-room Mach-O + prelink-plan extractor (pure Python stdlib). Inspects the
prelinked com.apple.iokit.IOCryptoAcceleratorFamily kext inside kernel.macho
using kernel.json extents. All binding addresses come from the verified image.

Fails loudly on any missing, ambiguous, or mismatched vtable, method slot,
metaclass registration, constructor, or destructor forwarding target.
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
VM_PROT_EXECUTE = 0x4

EXPECTED_SLIDE = -0x1000000
EXPECTED_AES_MODULE = "com.apple.iokit.IOCryptoAcceleratorFamily"
EXPECTED_20H392_AES_SHA256 = "03d2f6495e9429fe3ccd4cbba6e790026ed324b3a8e9a25bf4487a10064d7bf4"
EXPECTED_CLASS_NAME = b"IOAESAccelerator\0"
EXPECTED_CLASS_SIZE = 0x120
EXPECTED_METHOD_SLOTS = 181
EXPECTED_INHERITED_SLOTS = 162
RET = 0xD65F03C0

# Exact 20H392 slot order. The reference bindings supply only the symbol spellings.
OWNED_SLOT_NAMES: dict[int, str] = {
    0: "__ZN16IOAESAcceleratorD1Ev",
    1: "__ZN16IOAESAcceleratorD0Ev",
    7: "__ZNK16IOAESAccelerator12getMetaClassEv",
    86: "__ZN16IOAESAccelerator5startEP9IOService",
    111: "__ZNK16IOAESAccelerator11getWorkLoopEv",
    117: "__ZN16IOAESAccelerator20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_",
    168: "__ZN16IOAESAccelerator16getAlgorithmNameEv",
    169: "__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_",
    170: "__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_",
    171: "__ZN16IOAESAccelerator14isKeySupportedEj",
    172: "__ZN16IOAESAccelerator19getSupportedOptionsEv",
    173: "__ZN16IOAESAccelerator17performAESQuantumEP23IOAESAcceleratorCommand",
    174: "__ZN16IOAESAccelerator18completeAESQuantumEP23IOAESAcceleratorCommand",
    175: "__ZN16IOAESAccelerator19performImmediateAESEP23IOAESAcceleratorCommand",
    176: "__ZN16IOAESAccelerator18disableHardwareKeyEj",
    177: "__ZN16IOAESAccelerator17createSpecialKeysEv",
    178: "__ZN16IOAESAccelerator12_queueLockedEP23IOAESAcceleratorCommand",
    179: "__ZN16IOAESAccelerator13_startCommandEv",
    180: "__ZN16IOAESAccelerator12_completeAESEP23IOAESAcceleratorCommand",
}
OSMETA_C2 = "__ZN11OSMetaClassC2EPKcPKS_j"


class ExtractionError(ValueError):
    """Raised when the Mach-O or prelink contract cannot be uniquely verified."""


@dataclass(frozen=True)
class Extent:
    va: int
    size: int

    def contains(self, va: int, size: int) -> bool:
        return self.va <= va and va + size <= self.va + self.size


@dataclass(frozen=True)
class Segment:
    name: str
    backed: Extent
    fileoff: int
    executable: bool


class MachOImage:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 32:
            raise ExtractionError("Mach-O header truncated")
        magic, cputype, _, filetype, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", data)
        if (magic, cputype, filetype) != (MH_MAGIC_64, CPU_TYPE_ARM64, MH_EXECUTE):
            raise ExtractionError("expected arm64 MH_EXECUTE Mach-O")
        end = 32 + sizeofcmds
        if end > len(data):
            raise ExtractionError("Mach-O load commands exceed file size")

        self.segments: list[Segment] = []
        symtab: tuple[int, int, int, int] | None = None
        off = 32
        for _ in range(ncmds):
            if off + 8 > end:
                raise ExtractionError("truncated load command")
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmdsize < 8 or cmdsize % 8 or off + cmdsize > end:
                raise ExtractionError("malformed load command size")
            if cmd == LC_SEGMENT_64:
                if cmdsize < 72:
                    raise ExtractionError("truncated LC_SEGMENT_64")
                name, va, vmsize, fileoff, filesize, _, initprot = struct.unpack_from("<16s4Q2I", data, off + 8)
                name = name.split(b"\0", 1)[0].decode("ascii", "replace")
                if filesize > vmsize or fileoff + filesize > len(data) or va + vmsize > 1 << 64:
                    raise ExtractionError(f"invalid {name} Mach-O segment bounds")
                self.segments.append(Segment(name, Extent(va, filesize), fileoff, bool(initprot & VM_PROT_EXECUTE)))
            elif cmd == LC_SYMTAB:
                if cmdsize < 24 or symtab is not None:
                    raise ExtractionError("truncated or duplicate LC_SYMTAB")
                symtab = struct.unpack_from("<4I", data, off + 8)
            off += cmdsize
        if off != end:
            raise ExtractionError("Mach-O load command count does not match sizeofcmds")

        self.exports_by_va: dict[int, list[str]] = {}
        if symtab is None:
            return
        symoff, nsyms, stroff, strsize = symtab
        if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
            raise ExtractionError("LC_SYMTAB tables exceed file size")
        for i in range(nsyms):
            strx, n_type, _, _, value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
            # Defined, non-STAB N_SECT symbols only, as in the storage extractor.
            if (n_type & 0xEE) != 0x0E:
                continue
            if strx >= strsize:
                raise ExtractionError(f"symbol {i} string offset out of bounds")
            end = data.find(b"\0", stroff + strx, stroff + strsize)
            if end <= stroff + strx:
                raise ExtractionError(f"empty or unterminated symbol string at index {i}")
            name = data[stroff + strx:end].decode("ascii", "replace")
            self.exports_by_va.setdefault(value, []).append(name)

    def segment_for_va(self, va: int, size: int) -> Segment:
        hits = [seg for seg in self.segments if seg.backed.contains(va, size)]
        if len(hits) != 1:
            raise ExtractionError(f"VA {va:#x}+{size:#x} maps to {len(hits)} backed segments")
        return hits[0]

    def read_va(self, va: int, size: int) -> bytes:
        seg = self.segment_for_va(va, size)
        off = seg.fileoff + va - seg.backed.va
        return self.data[off:off + size]


def rel_branch(pc: int, insn: int) -> int:
    imm = insn & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return pc + imm * 4


def adrp_target(pc: int, insn: int) -> int:
    imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
    if imm & 0x100000:
        imm -= 0x200000
    return (pc & ~0xFFF) + imm * 0x1000


def adrp_add(pc: int, adrp: int, add: int, reg: int) -> int | None:
    if (adrp & 0x9F00001F) != (0x90000000 | reg):
        return None
    if (add & 0xFFC003FF) != (0x91000000 | (reg << 5) | reg):
        return None
    return adrp_target(pc, adrp) + ((add >> 10) & 0xFFF)


def leaf_address(img: MachOImage, text: Extent, pc: int) -> int | None:
    if pc % 4 or not text.contains(pc, 12):
        return None
    adrp, add, ret = struct.unpack("<3I", img.read_va(pc, 12))
    if ret != RET:
        return None
    return adrp_add(pc, adrp, add, 0)


def module_extent(plan: dict[str, Any], name: str, alignment: int) -> Extent:
    records = plan.get("extents")
    if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
        raise ExtractionError("plan extents must be an array of objects")
    matches = [e for e in records if e.get("module") == EXPECTED_AES_MODULE and e.get("segment") == name]
    if len(matches) != 1:
        raise ExtractionError(f"expected one {EXPECTED_AES_MODULE}.{name} extent, found {len(matches)}")
    va, size = matches[0].get("va"), matches[0].get("size")
    if type(va) is not int or type(size) is not int or va <= 0 or size <= 0 or va + size > 1 << 64:
        raise ExtractionError(f"invalid {EXPECTED_AES_MODULE}.{name} extent")
    if va % alignment or size % alignment:
        raise ExtractionError(f"unaligned {EXPECTED_AES_MODULE}.{name} extent")
    return Extent(va, size)


def find_vtable(img: MachOImage, text: Extent, const: Extent, strings: Extent) -> tuple[int, tuple[int, ...]]:
    blob = img.read_va(const.va, const.size)
    algorithm = b"AES-CBC\0"
    algorithm_offset = 16 + 168 * 8
    candidates: list[int] = []
    for off in range(0, len(blob) - (algorithm_offset + 8) + 1, 8):
        if blob[off:off + 16] != bytes(16):
            continue
        slot, = struct.unpack_from("<Q", blob, off + algorithm_offset)
        addr = leaf_address(img, text, slot)
        if addr is not None and strings.contains(addr, len(algorithm)) and img.read_va(addr, len(algorithm)) == algorithm:
            candidates.append(off)
    if len(candidates) != 1:
        raise ExtractionError(f"expected exactly one zero-header IOAESAccelerator vtable, found {len(candidates)}")

    off = candidates[0] + 16
    if off + (EXPECTED_METHOD_SLOTS + 1) * 8 > len(blob):
        raise ExtractionError("IOAESAccelerator vtable extends beyond __DATA_CONST")
    *pointers, sentinel = struct.unpack_from(f"<{EXPECTED_METHOD_SLOTS + 1}Q", blob, off)
    if sentinel:
        raise ExtractionError(f"expected zero terminator at slot {EXPECTED_METHOD_SLOTS}, got {sentinel:#x}")
    return const.va + off - 16, tuple(pointers)


def verify_metaclass(img: MachOImage, text: Extent, strings: Extent, data: Extent, slot: int) -> tuple[int, int]:
    meta = leaf_address(img, text, slot)
    if meta is None or meta % 8 or not data.contains(meta, 8):
        raise ExtractionError("slot 7 must return an aligned gMetaClass address in module __DATA")

    # Prove that the returned object is registered as IOAESAccelerator.
    blob = img.read_va(text.va, text.size)
    superclasses: list[int] = []
    for off in range(0, len(blob) - 31, 4):
        pc = text.va + off
        w = struct.unpack_from("<8I", blob, off)
        if adrp_add(pc, w[0], w[1], 0) != meta:
            continue
        name = adrp_add(pc + 8, w[2], w[3], 1)
        if name is None or not strings.contains(name, len(EXPECTED_CLASS_NAME)):
            continue
        if img.read_va(name, len(EXPECTED_CLASS_NAME)) != EXPECTED_CLASS_NAME:
            continue
        parent = adrp_add(pc + 16, w[4], w[5], 2)
        if parent is None or not data.contains(parent, 8) or parent == meta:
            continue
        if w[6] != (0x52800003 | (EXPECTED_CLASS_SIZE << 5)) or (w[7] & 0xFC000000) != 0x94000000:
            continue
        thunk = rel_branch(pc + 28, w[7])
        if not text.contains(thunk, 12):
            continue
        adrp, ldr, br = struct.unpack("<3I", img.read_va(thunk, 12))
        if (adrp & 0x9F00001F) != 0x90000010 or (ldr & 0xFFC003FF) != 0xF9400210 or br != 0xD61F0200:
            continue
        import_slot = adrp_target(thunk, adrp) + 8 * ((ldr >> 10) & 0xFFF)
        target, = struct.unpack("<Q", img.read_va(import_slot, 8))
        segment = img.segment_for_va(target, 4)
        if target % 4 or segment.name != "__TEXT_EXEC" or not segment.executable:
            continue
        if img.exports_by_va and OSMETA_C2 not in img.exports_by_va.get(target, []):
            continue
        superclasses.append(parent)
    if len(superclasses) != 1:
        raise ExtractionError(f"slot 7 target has {len(superclasses)} verified IOAESAccelerator metaclass registrations")
    return meta, superclasses[0]


def constructor_vptr(pc: int, words: tuple[int, ...]) -> int | None:
    if (
        words[:2] != (0xA9BF7BFD, 0x910003FD)
        or (words[2] & 0xFC000000) != 0x94000000
        or words[5:] != (0xF9000008, 0xA8C17BFD, RET)
    ):
        return None
    return adrp_add(pc + 12, words[3], words[4], 8)


def find_constructors(img: MachOImage, text: Extent, vptr: int) -> tuple[int, int, int, int]:
    blob = img.read_va(text.va, text.size)
    candidates: list[tuple[int, int]] = []
    for off in range(0, len(blob) - 31, 4):
        w = struct.unpack_from("<8I", blob, off)
        pc = text.va + off
        if constructor_vptr(pc, w) == vptr:
            candidates.append((pc, rel_branch(pc + 8, w[2])))
    if len(candidates) != 2:
        raise ExtractionError(f"expected exactly two IOAESAccelerator constructors, found {len(candidates)}")
    (c2, parent), (c1, other_parent) = candidates
    if parent != other_parent or not text.contains(parent, 32) or c2 <= parent < c1 + 32:
        raise ExtractionError("IOAESAccelerator constructors must call the same parent inside module __TEXT_EXEC")
    # The identical 20H392 C2/C1 stubs follow the order of the adjacent,
    # same-shaped constructor pairs with C2/C1 names in the kernel symtab.
    if c1 != c2 + 32:
        raise ExtractionError("expected adjacent C2/C1 constructor stubs in 20H392 order")
    parent_vptr = constructor_vptr(parent, struct.unpack("<8I", img.read_va(parent, 32)))
    if parent_vptr is None or parent_vptr == vptr:
        raise ExtractionError("parent constructor must install its own vptr")
    return c2, c1, parent, parent_vptr


def verify_destructors(img: MachOImage, text: Extent, d1: int) -> tuple[int, int]:
    d2 = d1 - 4
    if not text.contains(d2, 8):
        raise ExtractionError("D2/D1 entries extend outside module __TEXT_EXEC")
    targets = []
    for name, pc in (("D2", d2), ("D1", d1)):
        insn, = struct.unpack("<I", img.read_va(pc, 4))
        if (insn & 0xFC000000) != 0x14000000:
            raise ExtractionError(f"{name} at {pc:#x} must be an unconditional tail branch")
        targets.append(rel_branch(pc, insn))
    parent, other_parent = targets
    if parent != other_parent or not text.contains(parent, 4) or parent in (d2, d1):
        raise ExtractionError("D2 and D1 must tail-branch to the same parent inside module __TEXT_EXEC")
    return d2, parent


def extract_bindings(kernel_path: Path, plan_path: Path) -> dict[str, Any]:
    kernel_bytes = kernel_path.read_bytes()
    kernel_sha256 = hashlib.sha256(kernel_bytes).hexdigest()
    plan = json.loads(plan_path.read_text())
    if not isinstance(plan, dict):
        raise ExtractionError("expected a prelink plan JSON object")
    if plan.get("candidate_sha256") != kernel_sha256:
        raise ExtractionError(f"{kernel_path}: sha256 {kernel_sha256} != plan candidate_sha256 {plan.get('candidate_sha256')}")
    if plan.get("slide") != EXPECTED_SLIDE:
        raise ExtractionError(f"expected prelink slide {EXPECTED_SLIDE:#x}, got {plan.get('slide')}")
    digests = plan.get("original_executable_sha256")
    aes_sha256 = digests.get(EXPECTED_AES_MODULE) if isinstance(digests, dict) else None
    if aes_sha256 != EXPECTED_20H392_AES_SHA256:
        raise ExtractionError(f"{EXPECTED_AES_MODULE} executable sha256 {aes_sha256} != pinned {EXPECTED_20H392_AES_SHA256}")

    strings = module_extent(plan, "__TEXT", 1)
    text = module_extent(plan, "__TEXT_EXEC", 4)
    const = module_extent(plan, "__DATA_CONST", 8)
    data = module_extent(plan, "__DATA", 8)
    img = MachOImage(kernel_bytes)
    for extent, name in ((strings, "__PRELINK_TEXT"), (text, "__PLK_TEXT_EXEC"),
                         (const, "__PLK_DATA_CONST"), (data, "__PRELINK_DATA")):
        segment = img.segment_for_va(extent.va, extent.size)
        if segment.name != name or segment.executable != (extent == text):
            raise ExtractionError(f"module extent at {extent.va:#x} must map to Mach-O {name}")

    vtable, pointers = find_vtable(img, text, const, strings)
    methods: list[dict[str, Any]] = []
    inherited = 0
    export_matches = 0
    for slot, ptr in enumerate(pointers):
        if not ptr or ptr % 4:
            raise ExtractionError(f"slot {slot} ({ptr:#x}) is not an aligned callable address")
        in_own = text.contains(ptr, 4)
        name = OWNED_SLOT_NAMES.get(slot)
        if in_own != (name is not None):
            raise ExtractionError(f"unexpected module ownership for slot {slot} ({ptr:#x})")
        names: list[str] = []
        if not in_own:
            segment = img.segment_for_va(ptr, 4)
            if segment.name != "__TEXT_EXEC" or not segment.executable:
                raise ExtractionError(f"inherited slot {slot} ({ptr:#x}) is outside kernel executable text")
            names = sorted(set(img.exports_by_va.get(ptr, [])))
            if img.exports_by_va and not names:
                raise ExtractionError(f"inherited slot {slot} ({ptr:#x}) has no defined kernel export")
            inherited += 1
            export_matches += bool(names)
        methods.append({
            "slot": slot,
            "kind": "owned" if in_own else "inherited_kernel",
            "reference_name": names[0] if names else name,
            "candidate_target": hex(ptr),
            "kernel_names": names,
        })
    if inherited != EXPECTED_INHERITED_SLOTS or (img.exports_by_va and export_matches != EXPECTED_INHERITED_SLOTS):
        raise ExtractionError(f"expected {EXPECTED_INHERITED_SLOTS} inherited slots, got {inherited} ({export_matches} exports)")

    meta, super_meta = verify_metaclass(img, text, strings, data, pointers[7])
    c2, c1, parent_ctor, parent_vptr = find_constructors(img, text, vtable + 16)
    d2, parent_dtor = verify_destructors(img, text, pointers[0])
    if parent_vptr % 8 or not const.contains(parent_vptr - 16, 16 + 8 * 8):
        raise ExtractionError("parent vtable is outside the module's aligned __DATA_CONST range")
    if img.read_va(parent_vptr - 16, 16) != bytes(16):
        raise ExtractionError("expected a zero parent vtable header")
    parent_slots = struct.unpack("<8Q", img.read_va(parent_vptr, 8 * 8))
    if leaf_address(img, text, parent_slots[7]) != super_meta:
        raise ExtractionError("parent vtable getMetaClass does not return the registered superclass")
    if parent_slots[0] != parent_dtor + 4:
        raise ExtractionError("D2 and D1 must forward to the base destructor of the registered superclass")
    bindings = {
        "__ZN16IOAESAccelerator10gMetaClassE": meta,
        "__ZN16IOAESAcceleratorC2EPK11OSMetaClass": c2,
        "__ZN16IOAESAcceleratorD2Ev": d2,
        **{name: pointers[slot] for slot, name in OWNED_SLOT_NAMES.items()},
    }

    return {
        "os_build": "20H392",
        "os_version": "16.7.16",
        "module": EXPECTED_AES_MODULE,
        "candidate_sha256": kernel_sha256,
        "original_kernelcache_sha256": plan.get("original_sha256"),
        "original_executable_sha256": aes_sha256,
        "slide": EXPECTED_SLIDE,
        "aes_text_exec": {"va": hex(text.va), "size": hex(text.size)},
        "aes_data_const": {"va": hex(const.va), "size": hex(const.size)},
        "method_slots": EXPECTED_METHOD_SLOTS,
        "inherited_kernel_methods": inherited,
        "inherited_export_matches": export_matches if img.exports_by_va else None,
        "owned_slots_count": len(OWNED_SLOT_NAMES),
        "vtable": hex(vtable),
        "vptr": hex(vtable + 16),
        "vtable_terminator_slot": EXPECTED_METHOD_SLOTS,
        "original_metaclass": hex(meta),
        "original_base_constructor": hex(c2),
        "original_complete_constructor": hex(c1),
        "parent_constructor": hex(parent_ctor),
        "original_base_destructor": hex(d2),
        "parent_destructor": hex(parent_dtor),
        "bindings": {name: hex(value) for name, value in sorted(bindings.items())},
        "methods": methods,
    }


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
    parser.add_argument("--json-out", type=Path, help="Write deterministic JSON binding report")
    parser.add_argument("--asm-out", type=Path, help="Write .S alias file for the 22 bindings")
    args = parser.parse_args(argv)

    plan = args.plan or default_plan_path(args.kernel)
    report = extract_bindings(args.kernel, plan)
    outputs = [(args.json_out, json.dumps(report, indent=2, sort_keys=True) + "\n"),
               (args.asm_out, render_asm(report["bindings"]))]
    used_paths = [args.kernel, plan]
    for path, _ in outputs:
        if path is None:
            continue
        if any(path.resolve() == other.resolve() or (path.exists() and other.exists() and path.samefile(other))
               for other in used_paths):
            raise ExtractionError(f"output path {path} overlaps an input or another output")
        used_paths.append(path)
    for path, content in outputs:
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    print(
        f"PASS: {report['module']} 20H392 IOAESAccelerator "
        f"slots={report['method_slots']} (inherited={report['inherited_kernel_methods']}, "
        f"owned={report['owned_slots_count']}, export_matches={report['inherited_export_matches']}) "
        f"vtable={report['vtable']} meta={report['original_metaclass']} "
        f"C2={report['original_base_constructor']} D2={report['original_base_destructor']} "
        f"bindings={len(report['bindings'])}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
