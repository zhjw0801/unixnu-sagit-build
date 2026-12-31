#!/usr/bin/env python3
"""Recover the stock 20H392 IOHIDDevice ABI evidence.

This tool maps the 54 unresolved IOHIDDevice imports from the current
SagitDigitizer link report onto the stock 20H392 vtable and implementation
anchors.  The addresses are evidence from the pinned stock kernelcache only.
They are never emitted as linkable replacement symbols for a rebuilt kernel.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
AUDIT_PATH = ROOT / "tools/audit-20h392-hid-abi.py"
PINNED_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
IOHID_UUID = "ba576f00111f36d28d3f02226d4183e0"
IOHID_TEXT_EXEC_SHA256 = "65bd5c8a6d32f2cb18ffb7f1497ae89c6156ee4f0b7f40ed28f33f854155b099"
IOHID_LOAD_ADDRESS = 0xFFFF_FFF0_04E1_A6C0
IOHID_TEXT_EXEC_ADDRESS = 0xFFFF_FFF0_0570_D000
IOHID_TEXT_EXEC_SIZE = 0x438A4
IOHID_DEVICE_CLASS_STRING = 0xFFFF_FFF0_04E1_BC54
VTABLE_TABLE_START = 0xFFFF_FFF0_06CB_A2C0
VTABLE_ADDRESS_POINT = 0xFFFF_FFF0_06CB_A2D0
VTABLE_SLOT_COUNT = 207
PURE_VIRTUAL = 0xFFFF_FFF0_0770_ACE4
GMETACLASS = 0xFFFF_FFF0_07A1_28E0
METACLASS_CONSTRUCTOR = 0xFFFF_FFF0_0571_AB64
INSTANCE_CONSTRUCTOR = 0xFFFF_FFF0_0571_AB9C
INSTANCE_DESTRUCTOR = 0xFFFF_FFF0_0571_ABBC


# These are the 45 IOHIDDevice virtual imports in the current Digitizer link
# report.  Slot numbers are relative to the stock IOHIDDevice address point.
VIRTUAL_SLOT_MAP = {
    "__ZN11IOHIDDevice4initEP12OSDictionary": 21,
    "__ZN11IOHIDDevice11setPropertyEPK8OSSymbolP8OSObject": 23,
    "__ZN11IOHIDDevice13willTerminateEP9IOServicej": 76,
    "__ZN11IOHIDDevice15configureReportEP19IOReportChannelListjPvS2_": 81,
    "__ZN11IOHIDDevice12updateReportEP19IOReportChannelListjPvS2_": 82,
    "__ZN11IOHIDDevice5startEP9IOService": 86,
    "__ZN11IOHIDDevice4stopEP9IOService": 87,
    "__ZN11IOHIDDevice10handleOpenEP9IOServicejPv": 91,
    "__ZN11IOHIDDevice11handleCloseEP9IOServicej": 92,
    "__ZNK11IOHIDDevice12handleIsOpenEPK9IOService": 93,
    "__ZN11IOHIDDevice18matchPropertyTableEP12OSDictionaryPi": 101,
    "__ZN11IOHIDDevice7messageEjP9IOServicePv": 132,
    "__ZN11IOHIDDevice13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient": 140,
    "__ZN11IOHIDDevice17publishPropertiesEP9IOService": 170,
    "__ZNK11IOHIDDevice21newManufacturerStringEv": 172,
    "__ZNK11IOHIDDevice17newVendorIDNumberEv": 174,
    "__ZNK11IOHIDDevice18newProductIDNumberEv": 175,
    "__ZNK11IOHIDDevice16newVersionNumberEv": 176,
    "__ZNK11IOHIDDevice15newSerialNumberEv": 177,
    "__ZNK11IOHIDDevice21newPrimaryUsageNumberEv": 178,
    "__ZNK11IOHIDDevice25newPrimaryUsagePageNumberEv": 179,
    "__ZN11IOHIDDevice12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej": 181,
    "__ZNK11IOHIDDevice33getMemoryWithCurrentElementValuesEv": 184,
    "__ZN11IOHIDDevice15registerElementEP19IOHIDElementPrivatePj": 185,
    "__ZN11IOHIDDevice18startEventDeliveryEP15IOHIDEventQueuejj": 186,
    "__ZN11IOHIDDevice17stopEventDeliveryEP15IOHIDEventQueuej": 187,
    "__ZN11IOHIDDevice18checkEventDeliveryEP15IOHIDEventQueuejPb": 188,
    "__ZN11IOHIDDevice19updateElementValuesEPjj": 189,
    "__ZN11IOHIDDevice17postElementValuesEPjj": 190,
    "__ZNK11IOHIDDevice21newSerialNumberStringEv": 191,
    "__ZNK11IOHIDDevice19newLocationIDNumberEv": 192,
    "__ZN11IOHIDDevice9getReportEP18IOMemoryDescriptor15IOHIDReportTypejjP15IOHIDCompletion": 193,
    "__ZN11IOHIDDevice9setReportEP18IOMemoryDescriptor15IOHIDReportTypejjP15IOHIDCompletion": 194,
    "__ZNK11IOHIDDevice23newVendorIDSourceNumberEv": 195,
    "__ZNK11IOHIDDevice20newCountryCodeNumberEv": 196,
    "__ZN11IOHIDDevice20handleReportWithTimeEyP18IOMemoryDescriptor15IOHIDReportTypej": 197,
    "__ZNK11IOHIDDevice23newReportIntervalNumberEv": 198,
    "__ZN11IOHIDDevice25handleReportWithTimeAsyncEyP18IOMemoryDescriptor15IOHIDReportTypejjP15IOHIDCompletion": 199,
    "__ZN11IOHIDDevice19newDeviceUsagePairsEv": 200,
    "__ZN11IOHIDDevice15createInterfaceEj": 201,
    "__ZN11IOHIDDevice16destroyInterfaceEj": 202,
    "__ZN11IOHIDDevice10conformsToEjj": 203,
    "__ZN11IOHIDDevice14completeReportEP8OSActionij": 204,
    "__ZN11IOHIDDevice19updateElementValuesEPjjjjP15IOHIDCompletionP24IOBufferMemoryDescriptor": 205,
    "__ZN11IOHIDDevice17postElementValuesEPjjjjP15IOHIDCompletion": 206,
}

NON_VTABLE_ADDRESSES = {
    "__ZTV11IOHIDDevice": VTABLE_TABLE_START,
    "__ZN11IOHIDDevice10gMetaClassE": GMETACLASS,
    "__ZN11IOHIDDeviceC2EPK11OSMetaClass": INSTANCE_CONSTRUCTOR,
    "__ZN11IOHIDDeviceD2Ev": INSTANCE_DESTRUCTOR,
    "__ZN11IOHIDDevice11_Start_ImplEP9IOService": 0xFFFF_FFF0_0572_0AE0,
    "__ZN11IOHIDDevice17_SetProperty_ImplEP24IOBufferMemoryDescriptor": 0xFFFF_FFF0_0572_0B48,
    "__ZN11IOHIDDevice18_HandleReport_ImplEyP18IOMemoryDescriptorj15IOHIDReportTypej": 0xFFFF_FFF0_0572_0B50,
    "__ZN11IOHIDDevice19_ProcessReport_ImplE20HIDReportCommandTypeP18IOMemoryDescriptor15IOHIDReportTypejjP8OSAction": 0xFFFF_FFF0_0572_0B4C,
    "__ZN11IOHIDDevice20_CompleteReport_ImplEP8OSActionij": 0xFFFF_FFF0_0572_0CEC,
}


class RecoveryError(Exception):
    """Raised when the pinned stock evidence does not match."""


def _load_audit_module() -> Any:
    spec = importlib.util.spec_from_file_location("audit_20h392_hid_abi", AUDIT_PATH)
    if spec is None or spec.loader is None:
        raise RecoveryError(f"cannot load audit helper {AUDIT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_link_symbols(path: Path | None) -> set[str]:
    expected = set(VIRTUAL_SLOT_MAP) | set(NON_VTABLE_ADDRESSES)
    if path is None:
        return expected
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise RecoveryError(f"cannot read link report {path}: {exc}") from exc
    missing = payload.get("missing")
    if not isinstance(missing, list) or not all(isinstance(item, str) for item in missing):
        raise RecoveryError(f"link report {path} has no string missing-symbol list")
    actual = set(missing)
    if actual != expected or len(missing) != len(expected):
        raise RecoveryError(
            "link report missing-symbol set differs from the recovered 54-symbol set"
        )
    return actual


def _resolve_iohid(data: bytes, audit: Any) -> tuple[list[dict[str, object]], list[dict[str, object]], dict[str, object]]:
    top_segments, _ = audit._parse_macho_segments(
        data, 0, label="kernelcache", allowed_filetypes=(audit.MH_EXECUTE,)
    )
    section = audit._prelink_info_section(data)
    root, ids = audit._parse_prelink_xml(section)
    targets = audit._target_records(root, ids)
    record = next(
        item for item in targets if item["bundle_identifier"] == "com.apple.iokit.IOHIDFamily"
    )
    load_address = int(str(record["load_address"]), 0)
    if load_address != IOHID_LOAD_ADDRESS:
        raise RecoveryError(f"unexpected IOHIDFamily load address 0x{load_address:x}")
    header_offset = audit._file_offset_for_va(
        top_segments, load_address, audit.MACH_HEADER_64_SIZE, label="IOHIDFamily"
    )
    embedded_segments, symtab = audit._parse_macho_segments(
        data,
        header_offset,
        label="IOHIDFamily",
        allowed_filetypes=(audit.MH_KEXT_BUNDLE, audit.MH_EXECUTE),
    )
    identity, symbol_count, image_uuid, _ = audit._iohid_family_internal_evidence(data, record)
    if image_uuid != IOHID_UUID:
        raise RecoveryError(f"unexpected IOHIDFamily UUID {image_uuid}")
    if symbol_count != 0:
        raise RecoveryError(f"expected stripped IOHIDFamily LC_SYMTAB, got {symbol_count}")
    if identity["vm_address"] != f"0x{IOHID_TEXT_EXEC_ADDRESS:x}" or identity["size"] != IOHID_TEXT_EXEC_SIZE:
        raise RecoveryError("IOHIDFamily __TEXT_EXEC extent differs from the pinned target")
    if identity["sha256"] != IOHID_TEXT_EXEC_SHA256:
        raise RecoveryError("IOHIDFamily __TEXT_EXEC SHA-256 differs from the pinned target")
    return top_segments, embedded_segments, {
        "record": record,
        "identity": identity,
        "uuid": image_uuid,
        "symtab_symbol_count": symbol_count,
    }


def _symbols(blob, symtab):
    if not symtab:
        raise RecoveryError("missing symbol table")
    syms, count, strings, size = symtab
    if syms + 16 * count > len(blob) or strings + size > len(blob):
        raise RecoveryError("invalid Mach-O symbol/string extent")
    rows = []
    for offset in range(syms, syms + 16 * count, 16):
        index, kind, section, _, address = struct.unpack_from("<IBBHQ", blob, offset)
        end = blob.find(b"\0", strings + index, strings + size)
        if end < 0:
            raise RecoveryError("invalid symbol string")
        rows.append((blob[strings + index:end].decode(), kind, section, address))
    return rows


def object_slots(path, symbol, audit):
    """Follow the compiler's absolute 64-bit vtable relocations in an ARM64 MH_OBJECT."""
    raw = path.read_bytes()
    segments, symtab = audit._parse_macho_segments(raw, 0, label=path.name, allowed_filetypes=(1,))
    names = _symbols(raw, symtab)
    tables = [(section, address) for name, kind, section, address in names
              if name == symbol and kind & 0x0e == 0x0e]
    if len(tables) != 1:
        raise RecoveryError(f"{path.name}: expected one definition of {symbol}")
    ordinal, address = tables[0]
    sections = [sec for segment in segments for sec in segment["sections"]]
    if not 1 <= ordinal <= len(sections):
        raise RecoveryError("invalid vtable section")
    sec = sections[ordinal - 1]
    first = address - sec["vmaddr"] + 16
    end = first + 8 * VTABLE_SLOT_COUNT
    if first < 16 or end > sec["size"] or sec["reloff"] + 8 * sec["nreloc"] > len(raw):
        raise RecoveryError("invalid vtable bounds")
    relocs = {}
    for i in range(sec["nreloc"]):
        offset, bits = struct.unpack_from("<II", raw, sec["reloff"] + i * 8)
        if not first <= offset <= end:
            continue
        # ARM64_RELOC_UNSIGNED, extern, 8-byte, absolute.
        index = bits & 0xffffff
        if bits >> 24 != 0x0e or index >= len(names) or offset in relocs:
            raise RecoveryError("invalid or duplicate vtable relocation")
        relocs[offset] = names[index][0]
    if sorted(relocs) != list(range(first, end, 8)):
        raise RecoveryError(f"{symbol}: expected 207 contiguous pointer relocations")
    return [relocs[o] for o in sorted(relocs)], names


def _adrp(instruction, pc, reg):
    if instruction & 0x9f00001f != 0x90000000 | reg:
        raise RecoveryError(f"expected ADRP x{reg} at {pc:#x}")
    immediate = ((instruction >> 3) & 0x1ffffc) | ((instruction >> 29) & 3)
    return (pc & ~4095) + (((immediate ^ 0x100000) - 0x100000) << 12)


def instruction_evidence(data, segments, slots, audit):
    def read(addr, fmt):
        offset = audit._file_offset_for_va(segments, addr, struct.calcsize("<" + fmt), label="HID")
        return struct.unpack_from("<" + fmt, data, offset)

    def address(pc, reg):
        page, add = read(pc, "II")
        if add & 0xffc003ff != 0x91000000 | reg << 5 | reg:
            raise RecoveryError(f"expected ADD x{reg} at {pc + 4:#x}")
        return _adrp(page, pc, reg) + ((add >> 10) & 4095)

    def verify(value, expected, name):
        if value != expected:
            raise RecoveryError(f"unexpected {name}: {value!r}")

    _, symtab = audit._parse_macho_segments(data, 0, label="kernel", allowed_filetypes=(2,))
    exports = {name: addr for name, kind, _, addr in _symbols(data, symtab) if kind & 0xe == 0xe}

    def branch(pc, call, symbol):
        word, = read(pc, "I")
        verify(word >> 26, 37 if call else 5, "B/BL opcode")
        stub = pc + (((word & 0x3ffffff) ^ 0x2000000) - 0x2000000) * 4
        page, load, jump = read(stub, "III")
        verify(load & 0xffc003ff, 0xf9400210, "LDR x16")
        verify(jump, 0xd61f0200, "BR x16")
        got = _adrp(page, stub, 16) + ((load >> 10) & 4095) * 8
        verify(read(got, "Q")[0], exports[symbol], symbol)

    verify(address(METACLASS_CONSTRUCTOR + 8, 1), IOHID_DEVICE_CLASS_STRING, "class name")
    verify(read(METACLASS_CONSTRUCTOR + 24, "I")[0], 0x52801a03, "mov w3, #208")
    branch(METACLASS_CONSTRUCTOR + 28, True, "__ZN11OSMetaClassC2EPKcPKS_j")
    branch(INSTANCE_CONSTRUCTOR + 8, True, "__ZN9IOServiceC2EPK11OSMetaClass")
    verify(address(INSTANCE_CONSTRUCTOR + 12, 8), VTABLE_ADDRESS_POINT, "vptr")
    verify(read(INSTANCE_CONSTRUCTOR + 20, "I")[0], 0xf9000008, "str x8, [x0]")
    branch(INSTANCE_DESTRUCTOR, False, "__ZN9IOServiceD2Ev")
    verify(address(slots[7], 0), GMETACLASS, "metaclass accessor")
    verify(slots[180], exports["___cxa_pure_virtual"], "descriptor pure virtual")
    base = read(exports["__ZTV9IOService"] + 16, "168Q")
    changed = [i for i, value in enumerate(base) if value != slots[i]]
    verify(changed, [0, 1, 7, 12, 14, 21, 23, 76, 81, 82, 86, 87, 91, 92, 93, 101, 132, 140],
           "IOService overrides")
    # Offsets within the pinned Dispatch selector cases. Derive the five handler
    # pointers from their ADRP/ADD pairs, never from a rebuilt kernel address.
    handler_offsets = {"_Start_Impl": 0xc8, "_HandleReport_Impl": 0x120,
                       "_ProcessReport_Impl": 0x148, "_CompleteReport_Impl": 0x170,
                       "_SetProperty_Impl": 0x1a0}
    for name, delta in handler_offsets.items():
        target = next(v for k, v in NON_VTABLE_ADDRESSES.items() if name in k)
        verify(address(slots[12] + delta, 2), target, name)
    subclasses = {}
    for name, initializer, vptr in (
        ("AppleUserHIDDevice", 0xfffffff005712618, 0xfffffff006cb7ce8),
        ("IOHIDUserDevice", 0xfffffff005746948, 0xfffffff006cbf030),
    ):
        child = read(vptr, "207Q")
        verify(address(initializer, 0), address(child[7], 0), name)
        verify(read(address(initializer + 8, 1), f"{len(name) + 1}s")[0], name.encode() + b"\0", name)
        verify(address(initializer + 16, 2), GMETACLASS, "superclass")
        branch(initializer + 28, True, "__ZN11OSMetaClassC2EPKcPKS_j")
        overrides = [i for i, value in enumerate(child) if value != slots[i]]
        if 180 not in overrides or child[181] != slots[181]:
            raise RecoveryError(f"{name}: unexpected descriptor or input dispatch")
        subclasses[name] = {"address_point": hex(vptr), "initializer": hex(initializer),
                            "overrides": overrides, "descriptor": hex(child[180])}
    return subclasses, exports


def _read_vtable(data, top_segments, audit):
    offset = audit._file_offset_for_va(top_segments, VTABLE_TABLE_START,
                                       (2 + VTABLE_SLOT_COUNT + 3) * 8, label="IOHIDDevice")
    words = struct.unpack_from(f"<{2 + VTABLE_SLOT_COUNT + 3}Q", data, offset)
    if words[:2] != (0, 0) or words[-3:] != (0, 0, 0) or not all(words[2:-3]):
        raise RecoveryError("unexpected ABI header, null slot, or vtable boundary")
    return words[2:-3]


def crosscheck_objects(pair, base, audit, slots, exports):
    details = {"relocation_count": 0, "method": "stock metadata only"}
    if pair is None:
        return details
    derived, names = object_slots(pair, "__ZTV14SagitDigitizer", audit)
    imports = {name for name, kind, _, _ in names if kind == 1 and "11IOHIDDevice" in name}
    if imports != set(VIRTUAL_SLOT_MAP) | set(NON_VTABLE_ADDRESSES):
        raise RecoveryError("partial object differs from the 54 required IOHIDDevice imports")
    observed = {name: i for i, name in enumerate(derived) if name in imports}
    if observed != VIRTUAL_SLOT_MAP:
        raise RecoveryError("compiler's IOHIDDevice virtual slots differ from the calibration")
    details.update(method="ARM64 vtable relocations and target instructions",
                   object_sha256=hashlib.sha256(pair.read_bytes()).hexdigest(),
                   relocation_count=len(derived))
    if base is not None:
        source, base_names = object_slots(base, "__ZTV11IOHIDDevice", audit)
        definitions = {name for name, kind, _, _ in base_names if kind & 0x0f == 0x0f}
        if imports - definitions:
            raise RecoveryError("source base object is missing IOHIDDevice definitions")
        changes = [i for i, name in enumerate(derived) if name != source[i]]
        if changes != [0, 1, 7, 14, 111, 168, 169, 171, 173, 180, 182, 183]:
            raise RecoveryError(f"unexpected source driver overrides: {changes}")
        for i, name in enumerate(source):
            if "11IOHIDDevice" not in name and exports.get(name) != slots[i]:
                raise RecoveryError(f"mismatched original inherited slot {i}: {name}")
        details.update(base_sha256=hashlib.sha256(base.read_bytes()).hexdigest(),
                       source_overrides=changes, source_definitions=len(imports))
    return details


def recover(kernelcache: Path, expected_sha256: str, link_report: Path | None,
            pair: Path | None = None, base: Path | None = None) -> dict[str, object]:
    audit = _load_audit_module()
    data = kernelcache.read_bytes()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    expected = expected_sha256.lower()
    if actual_sha256 != expected:
        raise RecoveryError(f"kernelcache SHA-256 mismatch: expected {expected}, got {actual_sha256}")
    if actual_sha256 != PINNED_SHA256:
        raise RecoveryError("the supplied kernelcache is not the pinned 20H392 stock image")

    top_segments, embedded_segments, iohid = _resolve_iohid(data, audit)
    slots = _read_vtable(data, top_segments, audit)
    executable_ranges = audit._executable_vm_ranges(top_segments, embedded_segments)
    for symbol, slot in VIRTUAL_SLOT_MAP.items():
        address = slots[slot]
        if not audit._is_executable_pointer(address, executable_ranges):
            raise RecoveryError(f"slot {slot} for {symbol} is not executable: 0x{address:x}")
    if slots[180] != PURE_VIRTUAL:
        raise RecoveryError(f"slot 180 is not the target pure-virtual stub: 0x{slots[180]:x}")
    class_strings = audit._embedded_file_backed_sections(data, top_segments, embedded_segments, label="IOHIDFamily")
    classes = audit._exact_class_strings(data, class_strings)
    class_record = next((item for item in classes if item["name"] == "IOHIDDevice"), None)
    if class_record is None or int(str(class_record["vm_address"]), 0) != IOHID_DEVICE_CLASS_STRING:
        raise RecoveryError("IOHIDDevice class string anchor does not match the pinned image")

    subclasses, exports = instruction_evidence(data, top_segments, slots, audit)
    if link_report:
        link = json.loads(link_report.read_bytes())
        pair = pair or link_report.with_name("SagitHID.partial.o")
        digest = hashlib.sha256(pair.read_bytes()).hexdigest()
        if link["object_sha256"]["SagitHID.partial.o"] != digest:
            raise RecoveryError("partial object SHA-256 differs from link report")
    if base is not None and pair is None:
        raise RecoveryError("--base-object requires --object or --link-report")
    checked = crosscheck_objects(pair, base, audit, slots, exports)
    unresolved = _read_link_symbols(link_report) if pair else set()
    virtual_bindings = [
        {
            "symbol": symbol,
            "slot": VIRTUAL_SLOT_MAP[symbol],
            "byte_offset": VIRTUAL_SLOT_MAP[symbol] * 8,
            "stock_va": f"0x{slots[VIRTUAL_SLOT_MAP[symbol]]:x}",
        }
        for symbol in sorted(VIRTUAL_SLOT_MAP)
    ]
    non_vtable_bindings = [
        {"symbol": symbol, "stock_va": f"0x{NON_VTABLE_ADDRESSES[symbol]:x}"}
        for symbol in sorted(NON_VTABLE_ADDRESSES)
    ]
    return {
        "report": "M6c stock 20H392 IOHIDDevice ABI recovery",
        "qualification": {
            "native_hid_abi": "UNQUALIFIED",
            "stock_only": True,
            "linkable": False,
            "runtime_verified": False,
        },
        "target": {
            "kernelcache": str(kernelcache),
            "kernelcache_sha256": actual_sha256,
            "iohid_family_uuid": iohid["uuid"],
            "iohid_family_text_exec_sha256": iohid["identity"]["sha256"],
            "iohid_family_load_address": f"0x{IOHID_LOAD_ADDRESS:x}",
            "iohid_device_class_string": f"0x{IOHID_DEVICE_CLASS_STRING:x}",
            "iohid_device_instance_size": "0xd0",
            "symtab_symbol_count": iohid["symtab_symbol_count"],
        },
        "vtable": {
            "symbol": "__ZTV11IOHIDDevice",
            "table_start": f"0x{VTABLE_TABLE_START:x}",
            "address_point": f"0x{VTABLE_ADDRESS_POINT:x}",
            "header_qwords": [0, 0],
            "slot_count": VTABLE_SLOT_COUNT,
            "slot_180": f"0x{slots[180]:x}",
            "slot_207": "0x0",
            "trailing_zero_qwords": 3,
            "all_recovered_virtual_slots_executable": True,
        },
        "subclasses": subclasses,
        "non_vtable_bindings": non_vtable_bindings,
        "virtual_bindings": virtual_bindings,
        "unresolved_import_count": len(unresolved),
        "unresolved_imports": sorted(unresolved),
        "source_crosscheck": {
            "iohid_family_source": "artifacts/local-mac-inputs/IOHIDFamily-1915.140.3",
            "link_report": str(link_report) if link_report else None,
            **checked,
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", required=True, type=Path)
    parser.add_argument("--expected-sha256", default=PINNED_SHA256)
    parser.add_argument("--link-report", type=Path)
    parser.add_argument("--object", type=Path, help="ARM64 SagitHID.partial.o")
    parser.add_argument("--base-object", type=Path, help="source-built IOHIDDevice.o")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = recover(args.kernelcache, args.expected_sha256, args.link_report,
                         args.object, args.base_object)
    except (OSError, KeyError, ValueError, struct.error, RecoveryError) as exc:
        print(f"recover-20h392-hid-device-abi: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
