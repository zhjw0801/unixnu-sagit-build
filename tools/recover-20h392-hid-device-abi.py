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
VTABLE_SLOT_COUNT = 208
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
    if actual != expected:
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


def _read_vtable(data: bytes, top_segments: list[dict[str, object]], audit: Any) -> list[int]:
    if VTABLE_ADDRESS_POINT != VTABLE_TABLE_START + 0x10:
        raise RecoveryError("vtable table start and address point are inconsistent")
    file_offset = audit._file_offset_for_va(
        top_segments,
        VTABLE_ADDRESS_POINT,
        VTABLE_SLOT_COUNT * 8,
        label="IOHIDDevice vtable",
    )
    return [
        struct.unpack_from("<Q", data, file_offset + index * 8)[0]
        for index in range(VTABLE_SLOT_COUNT)
    ]


def recover(kernelcache: Path, expected_sha256: str, link_report: Path | None) -> dict[str, object]:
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

    unresolved = _read_link_symbols(link_report)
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
            "slot_207": f"0x{slots[207]:x}",
            "all_recovered_virtual_slots_executable": True,
        },
        "non_vtable_bindings": non_vtable_bindings,
        "virtual_bindings": virtual_bindings,
        "unresolved_import_count": len(unresolved),
        "unresolved_imports": sorted(unresolved),
        "source_crosscheck": {
            "iohid_family_source": "artifacts/local-mac-inputs/IOHIDFamily-1915.140.3",
            "link_report": str(link_report) if link_report else None,
            "method": "SagitHID.partial.o relocations aligned to stock vtable slots",
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", required=True, type=Path)
    parser.add_argument("--expected-sha256", default=PINNED_SHA256)
    parser.add_argument("--link-report", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = recover(args.kernelcache, args.expected_sha256, args.link_report)
    except (OSError, RecoveryError) as exc:
        print(f"recover-20h392-hid-device-abi: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
