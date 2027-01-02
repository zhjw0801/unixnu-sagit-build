"""Build the 20H392 source HID stack with the XNU target and Apple's IIG."""

import hashlib
import json
from pathlib import Path
import subprocess

from sagit_kernel_archive import STORAGE_HEADERS, TREE, XNU, compile_object, compile_record


CPP_UNITS = (
    "IOHIDDevice", "IOHIDInterface", "IOHIDDeviceElementContainer",
    "IOHIDElementPrivate", "IOHIDElementContainer", "IOHIDEventSource",
    "IOHIDEventQueue", "IOHIDReportElementQueue", "IOHIDFamilyPrivate", "IOHIDLibUserClient",
)


def sha256(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def generate_headers(feed, work, sdk, types):
    headers = work / "include"
    kit = headers / "IOKit"
    driverkit = headers / "HIDDriverKit"
    kit.mkdir(parents=True)
    driverkit.mkdir()
    family = feed / "IOHIDFamily"
    (kit / "hid").symlink_to(family)
    (kit / "hidevent").symlink_to(family)
    (kit / "hidsystem").symlink_to(feed / "IOHIDSystem/IOKit/hidsystem")
    (kit / "IOReporter.h").symlink_to(XNU / "iokit/IOKit/IOKernelReporters.h")
    (driverkit / "IOHIDDeviceTypes.h").symlink_to(family / "IOHIDDeviceTypes.h")
    for name in types:
        subprocess.run([
            "xcrun", "iig", "--def", feed / f"HIDDriverKit/{name}.iig",
            "--header", driverkit / f"{name}.h", "--impl", work / f"{name}.iig.cpp",
            "--framework-name", "HIDDriverKit", "--", "-x", "c++", "-std=gnu++17",
            "-fno-exceptions", "-fno-rtti", "-D__IIG=1", "-DDRIVERKIT_PRIVATE=1",
            "-DPRIVATE_WIFI_ONLY=1", "-DXNU_PLATFORM_DriverKit=1", "-isysroot", sdk,
            "-I", headers, "-I", XNU / "iokit", "-I", XNU / "osfmk", "-I", XNU / "bsd",
            "-I", TREE / "build/xnu/ios-obj/bsd",
        ], check=True)
    return headers


def adapt_embedded_source(source, work):
    """Resolve optional desktop providers through IOKit in the RAM kernel.

    Keep the original seize conditions, ownership, permission checks and reports.
    This target has no desktop IOHIKeyboard, IOHIPointing or IOHIDSystem in XNU.
    """
    text = source.read_text()
    if source.name == "IOHIDDevice.cpp":
        for state in ("true", "false"):
            indent = "        " if state == "true" else "            "
            first = indent + "IOHIKeyboard * keyboard = OSDynamicCast(IOHIKeyboard, getProvider());"
            last = indent + "    pointing->IOHIPointing::message(kIOHIDSystemDeviceSeizeRequestMessage, this, (void *)" + state + ");"
            start = text.index("\n" + first) + 1
            end = text.index(last, start) + len(last)
            text = text[:start] + "\n".join(indent + line for line in (
                "IOService *provider = getProvider();",
                'if (provider && (provider->metaCast("IOHIKeyboard") || provider->metaCast("IOHIPointing"))) {',
                "    provider->message(kIOHIDSystemDeviceSeizeRequestMessage, this, (void *)" + state + ");",
            )) + text[end:]
        # init() can fail before allocating the private expansion.
        text = text.replace("void IOHIDDevice::free()\n{", """void IOHIDDevice::free()
{
    if (!_reserved) {
        return super::free();
    }""")
    elif source.name == "IOHIDFamilyPrivate.cpp":
        text = text.replace("IOHIDSystem *ioSys = IOHIDSystem::instance();", """
    OSDictionary *matching = IOService::serviceMatching("IOHIDSystem");
    IOService *ioSys = matching ? IOService::copyMatchingService(matching) : nullptr;
    OSSafeReleaseNULL(matching);""")
        text = text.replace("ioSys->message(kIOHIDSystemActivityTickle, sender, (void*)event);",
                            "ioSys->message(kIOHIDSystemActivityTickle, sender, (void*)event);\n        ioSys->release();")
    else:
        return source
    output = work / source.name
    output.write_text(text)
    return output


def adapt_touch_service(source, work):
    """Build the 1915.140.3 event service for a dedicated embedded touchscreen."""
    if sha256(source) != "4c0d15bbd851fdcc8372ee0d63ee8bb66d5fc00626473e3a7781836110dd1b44":
        raise ValueError("unexpected IOHIDEventService.cpp")
    text = source.read_text()

    def replace_between(first, last, replacement=""):
        nonlocal text
        start = text.index(first)
        end = text.index(last, start)
        text = text[:start] + replacement + text[end:]

    # Only the regular client is published in the public source. Keep its
    # initWithTask, permission checks and attach/start error handling intact.
    text = text.replace('#include "IOHIDEventServiceFastPathUserClient.h"', '')
    replace_between("    } else if (type == kIOHIDEventServiceFastPathUserClientType)",
                    "    if (client) {", "    } else {\n        return kIOReturnUnsupported;\n    }\n\n")
    # The public AppleHIDUsageTables.h omits the private headset, TopCase
    # and performance usages. Leave them out of this touch-only build.
    replace_between("    if (supportsHeadset(getReportElements()))", "    // For accurate results")
    replace_between("                case kHIDPage_AppleVendorTopCase:", "            }\n\n            // Cache device functions")
    replace_between("    if (_debugMask & kIOHIDDebugPerfEvent)", "    IOLockLock(_clientDictLock);")
    # There is no desktop IOHIDSystem, keyboard or consumer shim here.
    replace_between("    if (keyboardDevice && _keyboardShim", "    NUB_UNLOCK;")
    replace_between("IOHIDKeyboard * IOHIDEventService::newKeyboardShim (", "IOFixed IOHIDEventService::determineResolution")
    replace_between("    if (_keyboardShim != kLegacyShimDisabled) {", "\n}\n\n//======")
    replace_between("    if (event->getType() == kIOHIDEventTypeKeyboard &&", "    clock_get_uptime(&currentTime);")
    output = work / source.name
    output.write_text(text)
    return output


def compile_stack(feed, driver, work, *, with_family, pair_only=False, event_probe=None,
                  with_events=False):
    events = with_events or bool(event_probe)
    if events and (not with_family or pair_only):
        raise ValueError("the event layer requires the full source stack")
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    sdk_headers = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    types = ["IOHIDDevice"]
    if with_family:
        types.extend(["IOHIDInterface", "IOHIDEventService"])
    headers = generate_headers(feed, work, sdk, types)
    family = feed / "IOHIDFamily"
    system = feed / "IOHIDSystem"
    includes = (headers, STORAGE_HEADERS, family, system, headers / "IOKit/hidsystem",
                XNU / "osfmk", XNU / "osfmk/arm64", system / "IOHIDDescriptorParser")
    flags = ("-std=gnu++17", "-idirafter", str(sdk_headers),
             f"-ffile-prefix-map={work}=/sagit-digitizer", f"-ffile-prefix-map={feed}=/IOHIDFamily")
    record = compile_record()
    objects = []
    if with_family:
        flags += ("-include", str(driver.with_name("SagitHIDKeys.h")), "-DSAGIT_SOURCE_IOHID=1")
    if events:
        flags += ("-DSAGIT_SOURCE_EVENTS=1",)
        includes += (driver.parent,)
    if with_family and not pair_only:
        for unit in CPP_UNITS:
            src = adapt_embedded_source(family / f"{unit}.cpp", work)
            obj = work / f"{unit}.o"
            compile_object(record, src, obj, includes=includes, flags=flags)
            objects.append(obj)
        debug = work / "IOHIDDebug.o"
        compile_object(record, family / "IOHIDDebug.c", debug, language="c", includes=includes,
                       flags=("-std=gnu11", f"-ffile-prefix-map={feed}=/IOHIDFamily"))
        objects.append(debug)
        obj = work / "IOHIDInterface.iig.o"
        compile_object(record, work / "IOHIDInterface.iig.cpp", obj, includes=includes, flags=flags)
        objects.append(obj)
        if events:
            sources = [
                family / "IOHIDEvent.cpp", family / "IOHIDEventServiceQueue.cpp",
                family / "IOHIDEventServiceUserClient.cpp", work / "IOHIDEventService.iig.cpp",
                adapt_touch_service(family / "IOHIDEventService.cpp", work),
                driver.with_name("SagitTouchEventService.cpp"), driver.with_name("SagitTouchObserver.cpp"),
            ]
            if event_probe:
                sources.append(event_probe)
            for src in sources:
                obj = work / src.with_suffix(".o").name
                compile_object(record, src, obj, includes=includes, flags=flags)
                objects.append(obj)
    # Keep the original report's device/IIG pair first, including for isolated builds.
    pair = []
    for src in (driver, work / "IOHIDDevice.iig.cpp"):
        obj = work / src.with_suffix(".o").name
        checks = ("-Werror=overloaded-virtual", "-Werror=inconsistent-missing-override")
        compile_object(record, src, obj, includes=includes, flags=flags + checks)
        pair.append(obj)
    return pair + objects, sdk.name


def check_source_pair(objects, out):
    """Prove every IOHIDDevice dependency of the real driver/IIG pair has a definition."""
    pair = out / "SagitHID.partial.o"
    subprocess.run(["xcrun", "ld", "-r", "-S", "-arch", "arm64", "-platform_version",
                    "ios", "16.0", "16.0", "-o", pair, *objects[:2]], check=True)
    def symbols(path, flags):
        return set(subprocess.check_output(["xcrun", "nm", flags, "-j", path], text=True).splitlines())

    imports = {name for name in symbols(pair, "-u") if "11IOHIDDevice" in name}
    definitions = symbols(out / "IOHIDDevice.o", "-gU")
    missing = sorted(imports - definitions)
    if missing or len(imports) != 54:
        raise ValueError(f"IOHIDDevice imports: {len(imports)}/54, missing: {missing}")
    report = {
        "mode": "IOHIDFamily-1915.140.3 source", "runtime_verified": False,
        "iohid_device_imports": sorted(imports), "missing": missing,
        "objects": {o.name: sha256(o) for o in objects},
    }
    (out / "source-link.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
