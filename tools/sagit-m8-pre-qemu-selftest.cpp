// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "OriginalMobileFramebufferABI_20H392.h"
#include "SagitButtons.h"

#include <IOKit/IOUserClient.h>
#include <kern/task.h>
#include <libkern/OSAtomic.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSSymbol.h>

extern "C" IOService *sagit_native_mobile_display_create_for_dimensions(uint32_t, uint32_t);

// OSDynamicCast uses this pointer. Its target is the stock class object
// supplied by the display bindings, as in XNU's OSDefineMetaClass macro.
const OSMetaClass *const IOMobileFramebuffer::metaClass = &IOMobileFramebuffer::gMetaClass;

// Keep this little-endian wire layout in sync with RESULT in the QEMU runner.
struct __attribute__((packed)) SagitM8PreSelftestResult {
    uint32_t magic;
    uint32_t version;
    uint32_t iosurface_load_rc;
    uint32_t iomgfx_load_rc;
    uint64_t framebuffer_meta;
    uint64_t framebuffer_service_meta;
    uint64_t framebuffer_legacy_meta;
    uint64_t framebuffer_userclient_meta;
    uint64_t surface_root_meta;
    uint64_t sagit_meta;
    uint32_t super_match;
    uint32_t dynamic_cast_ok;
    uint32_t fb_registry_attached;
    uint32_t fb_registry_matched;
    uint32_t fb_registry_provider_match;
    uint32_t fb_registry_cleaned;
    uint32_t iosurface_root_published;
    uint32_t uc_open_rc;
    uint32_t uc_meta_match;
    uint32_t uc_provider_match;
    uint32_t uc_dims_rc;
    uint32_t uc_dims_output_count;
    uint32_t uc_width;
    uint32_t uc_height;
    uint32_t uc_close_rc;
    uint32_t before_rc;
    uint32_t width;
    uint32_t height;
    uint32_t release_client_rc;
    uint32_t released_ok;
    uint32_t buttons_neutral_after_force_release;
    uint8_t buttons_reports[8];
    uint8_t buttons_usage_mask;
};

static_assert(sizeof(SagitM8PreSelftestResult) == 157);

extern "C" __attribute__((noinline)) void sagit_m8_pre_selftest_checkpoint(
    const SagitM8PreSelftestResult *result);

extern "C" __attribute__((noinline)) void sagit_m8_pre_selftest_checkpoint(
    const SagitM8PreSelftestResult *result)
{
    asm volatile("" : : "r"(result) : "memory");
}

namespace {
const OSMetaClass *lookupMetaClass(const char *className)
{
    const OSSymbol *name = OSSymbol::withCString(className);
    if (!name) {
        return nullptr;
    }
    const OSMetaClass *meta = OSMetaClass::getMetaClassWithName(name);
    name->release();
    return meta;
}

void exerciseButtons(SagitM8PreSelftestResult &result)
{
    SagitButtons buttons;
    sagit_buttons_init(&buttons, nullptr);
    constexpr uint8_t power = SAGIT_BUTTONS_PON_POWER_MASK;
    constexpr uint8_t powerDown = power | SAGIT_BUTTONS_PON_RESIN_MASK;
    constexpr uint8_t upReleased = SAGIT_BUTTONS_GPIO6_VOL_UP_MASK;
    constexpr uint8_t upPressed = 0; // GPIO6 is active-low in the default config.
    auto *reports = result.buttons_reports;

    reports[0] = sagit_buttons_update(&buttons, power, upReleased, 0, 0);
    reports[1] = sagit_buttons_update(&buttons, power, upReleased, 0, 1);
    sagit_buttons_update(&buttons, powerDown, upReleased, 0, 2);
    reports[2] = sagit_buttons_update(&buttons, powerDown, upReleased, 0, 3);
    sagit_buttons_update(&buttons, power, upPressed, 0, 4);
    reports[3] = sagit_buttons_update(&buttons, power, upPressed, 0, 5);
    reports[4] = sagit_buttons_update(&buttons, powerDown, upPressed, 0, 6);
    reports[5] = sagit_buttons_update(&buttons, powerDown, upPressed, 0, 7);
    reports[6] = sagit_buttons_build_report(sagit_buttons_force_release(&buttons));
    sagit_buttons_update(&buttons, powerDown, upPressed, 0, 8);
    reports[7] = sagit_buttons_update(&buttons, powerDown, upPressed, 0, 9);

    for (uint8_t report : result.buttons_reports) {
        result.buttons_usage_mask |= report;
    }
    result.buttons_neutral_after_force_release = reports[6] == 0 && reports[7] == 0;
}
} // namespace

class SagitM8PreSelftest : public IOService {
    OSDeclareDefaultStructors(SagitM8PreSelftest)

public:
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(SagitM8PreSelftest, IOService)

bool SagitM8PreSelftest::start(IOService *provider)
{
    static volatile UInt32 started;
    if (!IOService::start(provider) || !OSCompareAndSwap(0, 1, &started)) {
        return false;
    }

    SagitM8PreSelftestResult result{};
    result.magic = 0x4d385354U;
    result.version = 4;
    result.uc_open_rc = static_cast<uint32_t>(kIOReturnNotReady);
    result.uc_dims_rc = static_cast<uint32_t>(kIOReturnNotReady);
    result.uc_close_rc = static_cast<uint32_t>(kIOReturnNotReady);
    result.before_rc = static_cast<uint32_t>(kIOReturnNotReady);
    result.release_client_rc = static_cast<uint32_t>(kIOReturnNotReady);
    result.iosurface_load_rc = static_cast<uint32_t>(
        OSKext::loadKextWithIdentifier("com.apple.iokit.IOSurface", false, false,
                                      kOSKextExcludeNone, kOSKextExcludeNone));
    result.iomgfx_load_rc = static_cast<uint32_t>(
        OSKext::loadKextWithIdentifier("com.apple.iokit.IOMobileGraphicsFamily", false));
    const auto *fbMeta = lookupMetaClass("IOMobileFramebuffer");
    const auto *fbUserClientMeta = lookupMetaClass("IOMobileFramebufferUserClient");
    const auto *sagitMeta = lookupMetaClass("SagitNativeMobileDisplay");
    const auto *surfaceRootMeta = lookupMetaClass("IOSurfaceRoot");
    result.framebuffer_meta = reinterpret_cast<uintptr_t>(fbMeta);
    result.framebuffer_service_meta = reinterpret_cast<uintptr_t>(lookupMetaClass("IOMobileFramebufferService"));
    result.framebuffer_legacy_meta = reinterpret_cast<uintptr_t>(lookupMetaClass("IOMobileFramebufferLegacy"));
    result.framebuffer_userclient_meta = reinterpret_cast<uintptr_t>(fbUserClientMeta);
    result.surface_root_meta = reinterpret_cast<uintptr_t>(surfaceRootMeta);
    result.sagit_meta = reinterpret_cast<uintptr_t>(sagitMeta);
    result.super_match = sagitMeta && fbMeta && sagitMeta->getSuperClass() == fbMeta;

    OSDictionary *surfMatch = IOService::serviceMatching("IOSurfaceRoot");
    IOService *surf = surfMatch ? IOService::copyMatchingService(surfMatch) : nullptr;
    if (!surf && surfMatch) {
        surf = IOService::waitForMatchingService(surfMatch, 2ULL * 1000000000ULL);
    }
    result.iosurface_root_published = (surf && surf->getMetaClass() == surfaceRootMeta) ? 1 : 0;
    OSSafeReleaseNULL(surf);
    OSSafeReleaseNULL(surfMatch);

    IOService *service = sagit_native_mobile_display_create_for_dimensions(1080, 1920);
    bool attached = service && service->attach(provider);
    result.fb_registry_attached = attached ? 1 : 0;
    if (attached) {
        service->setProperty("IOUserClientClass", "IOMobileFramebufferUserClient");
        service->registerService(kIOServiceSynchronous);
        OSDictionary *fbMatch = IOService::serviceMatching("IOMobileFramebuffer");
        IOService *matchedFb = fbMatch ? IOService::copyMatchingService(fbMatch) : nullptr;
        OSSafeReleaseNULL(fbMatch);
        result.fb_registry_matched = (matchedFb && matchedFb == service) ? 1 : 0;
        result.fb_registry_provider_match = (matchedFb && matchedFb->getProvider() == provider) ? 1 : 0;
        auto *fb = OSDynamicCast(IOMobileFramebuffer, matchedFb);
        result.dynamic_cast_ok = (fb != nullptr && fb == OSDynamicCast(IOMobileFramebuffer, service)) ? 1 : 0;
        if (fb) {
            result.before_rc = static_cast<uint32_t>(fb->beforeExternalMethod());
            uint32_t width = 0;
            uint32_t height = 0;
            fb->getDisplayDimensions(&width, &height);
            result.width = width;
            result.height = height;
            result.release_client_rc = static_cast<uint32_t>(fb->releaseClientState(nullptr));
        }
        if (matchedFb && fb) {
            IOUserClient *uc = nullptr;
            IOReturn ucOpenRc = matchedFb->newUserClient(kernel_task, nullptr, 0, nullptr, &uc);
            result.uc_open_rc = static_cast<uint32_t>(ucOpenRc);
            if (ucOpenRc == kIOReturnSuccess && uc) {
                result.uc_meta_match = (uc->getMetaClass() == fbUserClientMeta) ? 1 : 0;
                result.uc_provider_match = (uc->getProvider() == matchedFb) ? 1 : 0;
                uint64_t scalarOut[2] = {0, 0};
                IOExternalMethodArguments args = {};
                args.version = kIOExternalMethodArgumentsCurrentVersion;
                args.selector = 8;
                args.scalarOutput = scalarOut;
                args.scalarOutputCount = 2;
                IOReturn dimsRc = uc->externalMethod(8, &args);
                result.uc_dims_rc = static_cast<uint32_t>(dimsRc);
                result.uc_dims_output_count = args.scalarOutputCount;
                result.uc_width = static_cast<uint32_t>(scalarOut[0]);
                result.uc_height = static_cast<uint32_t>(scalarOut[1]);
                result.uc_close_rc = static_cast<uint32_t>(uc->clientClose());
                uc->terminate(kIOServiceSynchronous);
                uc->release();
            } else if (uc) {
                uc->release();
            }
        }
        OSSafeReleaseNULL(matchedFb);
        service->terminate(kIOServiceSynchronous);
        if (service->getProvider() == provider) {
            service->detach(provider);
        }
        service->release();
        result.released_ok = 1;
        OSDictionary *afterMatch = IOService::serviceMatching("IOMobileFramebuffer");
        IOService *afterTeardown = afterMatch ? IOService::copyMatchingService(afterMatch) : nullptr;
        OSSafeReleaseNULL(afterMatch);
        result.fb_registry_cleaned = (afterTeardown == nullptr) ? 1 : 0;
        OSSafeReleaseNULL(afterTeardown);
    } else if (service) {
        service->release();
    }

    exerciseButtons(result);
    sagit_m8_pre_selftest_checkpoint(&result);
    return false;
}
