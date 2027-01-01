// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only Wave 3 probe for live display, IOSurface and Consumer Control HID.
#include "OriginalMobileFramebufferABI_20H392.h"

#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/hid/IOHIDInterface.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <libkern/OSAtomic.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>

#include "IOHIDEventServiceQueue.h"
#include "SagitButtonEventService.h"
#include "SagitButtonsDevice.h"

extern "C" IOService *sagit_native_mobile_display_create_for_dimensions(uint32_t, uint32_t);

const OSMetaClass *const IOMobileFramebuffer::metaClass = &IOMobileFramebuffer::gMetaClass;

// Keep this little-endian wire layout in sync with RESULT in the QEMU runner.
struct __attribute__((packed)) SagitM8PreUnifiedResult {
    uint32_t magic = 0x4d38554eU;
    uint32_t version = 1;
    uint32_t status = 0;
    uint32_t iosurface_load_rc = 0;
    uint32_t iomgfx_load_rc = 0;
    uint64_t framebuffer_meta = 0;
    uint64_t framebuffer_service_meta = 0;
    uint64_t framebuffer_legacy_meta = 0;
    uint64_t framebuffer_userclient_meta = 0;
    uint64_t surface_root_meta = 0;
    uint64_t surface_userclient_meta = 0;
    uint64_t sagit_meta = 0;
    uint32_t super_match = 0;
    uint32_t iosurface_root_published = 0;
    uint32_t surf_uc_open_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t surf_uc_meta_match = 0;
    uint32_t surf_uc_provider_match = 0;
    uint32_t surf_uc_close_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t fb_registry_attached = 0;
    uint32_t fb_registry_matched = 0;
    uint32_t fb_registry_provider_match = 0;
    uint32_t dynamic_cast_ok = 0;
    uint32_t before_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t fb_width = 0;
    uint32_t fb_height = 0;
    uint32_t release_client_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t fb_uc_open_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t fb_uc_meta_match = 0;
    uint32_t fb_uc_provider_match = 0;
    uint32_t fb_uc_dims_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t fb_uc_dims_output_count = 0;
    uint32_t fb_uc_width = 0;
    uint32_t fb_uc_height = 0;
    uint32_t fb_uc_close_rc = static_cast<uint32_t>(kIOReturnNotReady);
    uint32_t btn_device_started = 0;
    uint32_t btn_interface_found = 0;
    uint32_t btn_service_started = 0;
    uint32_t btn_elements_count = 0;
    uint32_t btn_registry_matched = 0;
    uint32_t btn_wrong_usage_rejected = 0;
    uint32_t btn_client_opened = 0;
    uint32_t btn_client_closed = 0;
    uint32_t btn_registry_cleaned = 0;
    uint32_t btn_events_received = 0;
    uint32_t btn_events_enqueued = 0;
    uint32_t btn_payload_bytes_ok = 0;
    uint32_t btn_update_calls_ok = 0;
    uint32_t btn_force_release_ok = 0;
    uint32_t fb_coexisted_with_buttons = 0;
    uint32_t fb_released_ok = 0;
    uint32_t fb_registry_cleaned = 0;
    uint16_t event_pages[16] = {};
    uint16_t event_usages[16] = {};
    uint8_t event_downs[16] = {};
};
static_assert(sizeof(SagitM8PreUnifiedResult) == 312);

// The observer can also read the partial result if XNU stops on a panic.
extern "C" {
SagitM8PreUnifiedResult sagit_m8_pre_unified_result;
}

extern "C" __attribute__((noinline)) void
sagit_m8_pre_unified_checkpoint(const SagitM8PreUnifiedResult *result)
{
    asm volatile("" : : "r"(result) : "memory");
}

namespace {
enum Stage : uint32_t {
    DeviceSetup = 1, DeviceStart, InterfaceDiscovery, ServiceSetup, ServiceStart,
    ReportElements, RegistryMatch, WrongUsage, ClientStart, QueuePrepare,
    ClientOpen, Callback, Payload, Enqueue, Update, ForceRelease,
    EventCount, ClientClose, QueueComplete, ServiceTerminate, DeviceTerminate,
    RegistryCleanup, ThreadLaunch, IOSurfaceLoad, GraphicsLoad, MetaClasses,
    SurfacePublication, SurfaceOpen, SurfaceIdentity, SurfaceClose, SurfaceTerminate,
    DisplayAttach, DisplayMatch, DisplayMethods, FramebufferOpen, FramebufferIdentity,
    FramebufferDimensions, FramebufferClose, FramebufferTerminate, DisplayCoexistence,
    DisplayTerminate, DisplayRegistryCleanup,
};

const OSMetaClass *lookupMetaClass(const char *className)
{
    const OSSymbol *name = OSSymbol::withCString(className);
    if (!name)
        return nullptr;
    const auto *meta = OSMetaClass::getMetaClassWithName(name);
    name->release();
    return meta;
}

IOService *copyService(const char *className, uint64_t timeout = 0)
{
    auto *query = IOService::serviceMatching(className);
    auto *service = query ? IOService::copyMatchingService(query) : nullptr;
    if (!service && query && timeout)
        service = IOService::waitForMatchingService(query, timeout);
    OSSafeReleaseNULL(query);
    return service;
}

struct Consumer {
    SagitM8PreUnifiedResult &result;
    IOService *client;
    SagitButtonEventService *service;
    IOHIDEventServiceQueue *queue;
};

void receive(OSObject *target, OSObject *sender, void *context, OSObject *value, IOOptionBits)
{
    auto &consumer = *static_cast<Consumer *>(context);
    auto &result = consumer.result;
    if (result.status)
        return;
    auto *event = OSDynamicCast(IOHIDEvent, value);
    const auto index = result.btn_events_received;
    if (target != consumer.client || sender != consumer.service || !event ||
        event->getType() != kIOHIDEventTypeKeyboard) {
        result.status = Callback;
        return;
    }
    const auto page = event->getIntegerValue(kIOHIDEventFieldKeyboardUsagePage);
    const auto usage = event->getIntegerValue(kIOHIDEventFieldKeyboardUsage);
    const auto down = event->getIntegerValue(kIOHIDEventFieldKeyboardDown);
    constexpr uint16_t usages[] = {0x30, 0xea, 0xe9, 0xea, 0xe9, 0x40, 0x30, 0x40};
    constexpr uint8_t downs[] = {1, 1, 1, 0, 0, 1, 0, 0};
    if (page != 0x0c || index >= sizeof(downs) || usage != usages[index] || down != downs[index]) {
        result.status = Callback;
        return;
    }
    auto *bytes = event->createBytes();
    const bool valid = bytes && bytes->getLength() == event->getLength();
    OSSafeReleaseNULL(bytes);
    if (!valid) {
        result.status = Payload;
        return;
    }
    ++result.btn_payload_bytes_ok;
    if (!consumer.queue->enqueueEvent(event)) {
        result.status = Enqueue;
        return;
    }
    ++result.btn_events_enqueued;
    result.event_pages[index] = static_cast<uint16_t>(page);
    result.event_usages[index] = static_cast<uint16_t>(usage);
    result.event_downs[index] = static_cast<uint8_t>(down);
    ++result.btn_events_received;
}

IOHIDInterface *findInterface(SagitButtonsDevice *device)
{
    for (unsigned attempt = 0; attempt < 150; ++attempt) {
        auto *clients = device->getClientIterator();
        if (clients) {
            while (auto *entry = clients->getNextObject()) {
                auto *interface = OSDynamicCast(IOHIDInterface, entry);
                if (interface && !interface->isInactive() && interface->getProvider() == device &&
                    (interface->getState() & kIOServiceRegisteredState)) {
                    interface->retain();
                    clients->release();
                    return interface;
                }
            }
            clients->release();
        }
        IOSleep(10);
    }
    return nullptr;
}

OSDictionary *matchingButtons()
{
    auto *query = IOService::serviceMatching("IOHIDEventService");
    auto *page = OSNumber::withNumber(0x0c, 32);
    auto *usage = OSNumber::withNumber(0x01, 32);
    if (!query || !page || !usage || !query->setObject("PrimaryUsagePage", page) ||
        !query->setObject("PrimaryUsage", usage) ||
        !query->setObject("HIDDefaultBehavior", kOSBooleanTrue)) {
        OSSafeReleaseNULL(query);
    }
    OSSafeReleaseNULL(usage);
    OSSafeReleaseNULL(page);
    return query;
}

void checkRegistry(Consumer &consumer, OSDictionary *query)
{
    auto &result = consumer.result;
    auto *found = query ? IOService::waitForMatchingService(query, 2ULL * 1000000000) : nullptr;
    result.btn_registry_matched = found == consumer.service;
    OSSafeReleaseNULL(found);
    if (!result.btn_registry_matched) {
        result.status = RegistryMatch;
        return;
    }

    auto *wrong = OSDictionary::withDictionary(query);
    auto *usage = OSNumber::withNumber(0x02, 32);
    if (wrong && usage && wrong->setObject("PrimaryUsage", usage)) {
        auto *unexpected = IOService::copyMatchingService(wrong);
        result.btn_wrong_usage_rejected = unexpected == nullptr;
        OSSafeReleaseNULL(unexpected);
    }
    OSSafeReleaseNULL(usage);
    OSSafeReleaseNULL(wrong);
    if (!result.btn_wrong_usage_rejected)
        result.status = WrongUsage;
}

void driveButtons(Consumer &consumer)
{
    auto &result = consumer.result;
    constexpr uint8_t power = SAGIT_BUTTONS_PON_POWER_MASK;
    constexpr uint8_t powerDown = power | SAGIT_BUTTONS_PON_RESIN_MASK;
    constexpr uint8_t upReleased = SAGIT_BUTTONS_GPIO6_VOL_UP_MASK;
    constexpr uint8_t upPressed = 0;
    constexpr struct {
        uint8_t pon;
        uint8_t gpio6;
    } inputs[] = {
        {power, upReleased}, {power, upReleased},
        {powerDown, upReleased}, {powerDown, upReleased},
        {power, upPressed}, {power, upPressed},
        {powerDown, upPressed}, {powerDown, upPressed},
    };
    constexpr uint64_t tick = 1000000ULL;
    for (unsigned step = 0; step < 8; ++step) {
        const bool updated = consumer.service->update(tick * (step + 1), inputs[step].pon,
                                                      inputs[step].gpio6, 0, step);
        if (!updated && !result.status)
            result.status = Update;
        if (result.status)
            return;
    }
    if (result.btn_events_received != 6) {
        result.status = EventCount;
        return;
    }
    result.btn_force_release_ok = consumer.service->forceRelease(tick * 9);
    if (!result.btn_force_release_ok && !result.status)
        result.status = ForceRelease;
    if (result.status)
        return;
    if (result.btn_events_received != 8) {
        result.status = EventCount;
        return;
    }
    for (unsigned step = 8; step < 10; ++step) {
        const bool updated = consumer.service->update(tick * (step + 2), powerDown, upPressed, 0, step);
        if (!updated && !result.status)
            result.status = Update;
        if (result.status)
            return;
        if (result.btn_events_received != 8) {
            result.status = EventCount;
            return;
        }
    }
    result.btn_update_calls_ok = 1;
}

void exerciseQueue(Consumer &consumer, IOService *display)
{
    auto &result = consumer.result;
    consumer.queue = IOHIDEventServiceQueue::withCapacity(consumer.client, 4096);
    auto *memory = consumer.queue ? consumer.queue->getMemoryDescriptor() : nullptr;
    if (!memory || memory->prepare() != kIOReturnSuccess) {
        result.status = QueuePrepare;
    } else {
        if (consumer.service->open(consumer.client, 0, &consumer, receive)) {
            result.btn_client_opened = 1;
            driveButtons(consumer);
            if (!result.status) {
                auto *published = copyService("IOMobileFramebuffer");
                result.fb_coexisted_with_buttons = published == display;
                OSSafeReleaseNULL(published);
                if (!result.fb_coexisted_with_buttons)
                    result.status = DisplayCoexistence;
            }
            consumer.service->close(consumer.client);
            result.btn_client_closed = !consumer.service->isOpen(consumer.client);
            if (!result.btn_client_closed && !result.status)
                result.status = ClientClose;
        } else {
            result.status = ClientOpen;
        }
        if (memory->complete() != kIOReturnSuccess && !result.status)
            result.status = QueueComplete;
    }
    OSSafeReleaseNULL(consumer.queue);
}

void exerciseButtons(SagitM8PreUnifiedResult &result, IOService *display)
{
    auto *resources = IOService::getResourceService();
    auto *device = new SagitButtonsDevice;
    IOHIDInterface *interface = nullptr;
    SagitButtonEventService *service = nullptr;
    IOService *client = nullptr;
    OSDictionary *query = nullptr;
    bool deviceAttached = false;
    bool serviceAttached = false;
    bool clientAttached = false;
    do {
        if (!resources || !device || !device->init() || !device->prepareInput() ||
            !(deviceAttached = device->attach(resources))) {
            result.status = DeviceSetup;
            break;
        }
        if (!(result.btn_device_started = device->start(resources))) {
            result.status = DeviceStart;
            break;
        }
        interface = findInterface(device);
        if (!interface) {
            result.status = InterfaceDiscovery;
            break;
        }
        result.btn_interface_found = 1;
        service = new SagitButtonEventService;
        if (!service || !service->init() || !(serviceAttached = service->attach(interface))) {
            result.status = ServiceSetup;
            break;
        }
        if (!(result.btn_service_started = service->start(interface))) {
            result.status = ServiceStart;
            break;
        }
        auto *elements = service->getReportElements();
        result.btn_elements_count = elements ? elements->getCount() : 0;
        if (result.btn_elements_count != 7) {
            result.status = ReportElements;
            break;
        }
        Consumer consumer{result, nullptr, service, nullptr};
        query = matchingButtons();
        checkRegistry(consumer, query);
        if (result.status)
            break;
        client = new IOService;
        if (!client || !client->init() || !(clientAttached = client->attach(service)) ||
            !client->start(service)) {
            result.status = ClientStart;
            break;
        }
        consumer.client = client;
        exerciseQueue(consumer, display);
        client->stop(service);
    } while (false);

    if (clientAttached)
        client->detach(service);
    OSSafeReleaseNULL(client);
    if (result.btn_service_started) {
        if (!service->terminate(kIOServiceSynchronous) && !result.status)
            result.status = ServiceTerminate;
    } else if (serviceAttached) {
        service->detach(interface);
    }
    OSSafeReleaseNULL(service);
    OSSafeReleaseNULL(interface);
    if (result.btn_device_started) {
        if (!device->terminate() && !result.status)
            result.status = DeviceTerminate;
    } else if (deviceAttached) {
        device->detach(resources);
    }
    OSSafeReleaseNULL(device);
    if (query) {
        auto *remaining = IOService::copyMatchingService(query);
        result.btn_registry_cleaned = remaining == nullptr;
        OSSafeReleaseNULL(remaining);
        OSSafeReleaseNULL(query);
        if (!result.btn_registry_cleaned && !result.status)
            result.status = RegistryCleanup;
    }
}

void exerciseSurface(SagitM8PreUnifiedResult &result, IOService *surface, const OSMetaClass *meta)
{
    IOUserClient *client = nullptr;
    const IOReturn open = surface->newUserClient(kernel_task, nullptr, 0, nullptr, &client);
    result.surf_uc_open_rc = static_cast<uint32_t>(open);
    if (open != kIOReturnSuccess || !client) {
        result.status = SurfaceOpen;
        OSSafeReleaseNULL(client);
        return;
    }
    result.surf_uc_meta_match = client->getMetaClass() == meta;
    result.surf_uc_provider_match = client->getProvider() == surface;
    if (!result.surf_uc_meta_match || !result.surf_uc_provider_match)
        result.status = SurfaceIdentity;
    result.surf_uc_close_rc = static_cast<uint32_t>(client->clientClose());
    if (result.surf_uc_close_rc != kIOReturnSuccess && !result.status)
        result.status = SurfaceClose;
    if (!client->terminate(kIOServiceSynchronous) && !client->isInactive() && !result.status)
        result.status = SurfaceTerminate;
    client->release();
}

void exerciseFramebufferClient(SagitM8PreUnifiedResult &result, IOService *framebuffer,
                               const OSMetaClass *meta)
{
    IOUserClient *client = nullptr;
    const IOReturn open = framebuffer->newUserClient(kernel_task, nullptr, 0, nullptr, &client);
    result.fb_uc_open_rc = static_cast<uint32_t>(open);
    if (open != kIOReturnSuccess || !client) {
        result.status = FramebufferOpen;
        OSSafeReleaseNULL(client);
        return;
    }
    result.fb_uc_meta_match = client->getMetaClass() == meta;
    result.fb_uc_provider_match = client->getProvider() == framebuffer;
    if (result.fb_uc_meta_match && result.fb_uc_provider_match) {
        uint64_t output[2] = {};
        IOExternalMethodArguments args = {};
        args.version = kIOExternalMethodArgumentsCurrentVersion;
        args.selector = 8;
        args.scalarOutput = output;
        args.scalarOutputCount = 2;
        result.fb_uc_dims_rc = static_cast<uint32_t>(client->externalMethod(8, &args));
        result.fb_uc_dims_output_count = args.scalarOutputCount;
        result.fb_uc_width = static_cast<uint32_t>(output[0]);
        result.fb_uc_height = static_cast<uint32_t>(output[1]);
        if (result.fb_uc_dims_rc != kIOReturnSuccess || args.scalarOutputCount != 2 ||
            output[0] != 1080 || output[1] != 1920)
            result.status = FramebufferDimensions;
    } else {
        result.status = FramebufferIdentity;
    }
    result.fb_uc_close_rc = static_cast<uint32_t>(client->clientClose());
    if (result.fb_uc_close_rc != kIOReturnSuccess && !result.status)
        result.status = FramebufferClose;
    if (!client->terminate(kIOServiceSynchronous) && !client->isInactive() && !result.status)
        result.status = FramebufferTerminate;
    client->release();
}

void exerciseDisplay(SagitM8PreUnifiedResult &result, IOService *provider, const OSMetaClass *meta)
{
    auto *service = sagit_native_mobile_display_create_for_dimensions(1080, 1920);
    result.fb_registry_attached = service && service->attach(provider);
    if (!result.fb_registry_attached) {
        result.status = DisplayAttach;
        OSSafeReleaseNULL(service);
        return;
    }
    if (service->setProperty("IOUserClientClass", "IOMobileFramebufferUserClient")) {
        service->registerService(kIOServiceSynchronous);
    } else {
        result.status = DisplayMatch;
    }

    auto *query = IOService::serviceMatching("IOMobileFramebuffer");
    auto *matched = query ? IOService::copyMatchingService(query) : nullptr;
    result.fb_registry_matched = matched == service;
    result.fb_registry_provider_match = matched && matched->getProvider() == provider;
    auto *fb = OSDynamicCast(IOMobileFramebuffer, matched);
    result.dynamic_cast_ok = fb && fb == OSDynamicCast(IOMobileFramebuffer, service);
    if (!result.fb_registry_matched || !result.fb_registry_provider_match || !result.dynamic_cast_ok)
        result.status = DisplayMatch;
    if (!result.status) {
        uint32_t width = 0;
        uint32_t height = 0;
        result.before_rc = static_cast<uint32_t>(fb->beforeExternalMethod());
        fb->getDisplayDimensions(&width, &height);
        result.fb_width = width;
        result.fb_height = height;
        result.release_client_rc = static_cast<uint32_t>(fb->releaseClientState(nullptr));
        if (result.before_rc != kIOReturnSuccess || width != 1080 || height != 1920 ||
            result.release_client_rc != static_cast<uint32_t>(kIOReturnBadArgument))
            result.status = DisplayMethods;
    }
    if (!result.status)
        exerciseFramebufferClient(result, matched, meta);
    if (!result.status)
        exerciseButtons(result, service);

    OSSafeReleaseNULL(matched);
    if (!service->terminate(kIOServiceSynchronous) && !service->isInactive() && !result.status)
        result.status = DisplayTerminate;
    if (service->getProvider() == provider)
        service->detach(provider);
    service->release();
    result.fb_released_ok = 1;

    auto *remaining = query ? IOService::copyMatchingService(query) : nullptr;
    result.fb_registry_cleaned = query && !remaining;
    OSSafeReleaseNULL(remaining);
    OSSafeReleaseNULL(query);
    if (!result.fb_registry_cleaned && !result.status)
        result.status = DisplayRegistryCleanup;
}

void exerciseUnified(SagitM8PreUnifiedResult &result, IOService *provider)
{
    result.iosurface_load_rc = static_cast<uint32_t>(
        OSKext::loadKextWithIdentifier("com.apple.iokit.IOSurface", false, false,
                                      kOSKextExcludeNone, kOSKextExcludeNone));
    if (result.iosurface_load_rc != kIOReturnSuccess) {
        result.status = IOSurfaceLoad;
        return;
    }
    result.iomgfx_load_rc = static_cast<uint32_t>(
        OSKext::loadKextWithIdentifier("com.apple.iokit.IOMobileGraphicsFamily", false));
    if (result.iomgfx_load_rc != kIOReturnSuccess) {
        result.status = GraphicsLoad;
        return;
    }

    const auto *fb = lookupMetaClass("IOMobileFramebuffer");
    const auto *fbService = lookupMetaClass("IOMobileFramebufferService");
    const auto *fbLegacy = lookupMetaClass("IOMobileFramebufferLegacy");
    const auto *fbClient = lookupMetaClass("IOMobileFramebufferUserClient");
    const auto *surfaceRoot = lookupMetaClass("IOSurfaceRoot");
    const auto *surfaceClient = lookupMetaClass("IOSurfaceRootUserClient");
    const auto *sagit = lookupMetaClass("SagitNativeMobileDisplay");
    result.framebuffer_meta = reinterpret_cast<uintptr_t>(fb);
    result.framebuffer_service_meta = reinterpret_cast<uintptr_t>(fbService);
    result.framebuffer_legacy_meta = reinterpret_cast<uintptr_t>(fbLegacy);
    result.framebuffer_userclient_meta = reinterpret_cast<uintptr_t>(fbClient);
    result.surface_root_meta = reinterpret_cast<uintptr_t>(surfaceRoot);
    result.surface_userclient_meta = reinterpret_cast<uintptr_t>(surfaceClient);
    result.sagit_meta = reinterpret_cast<uintptr_t>(sagit);
    result.super_match = sagit && fb && sagit->getSuperClass() == fb;
    if (!result.super_match || !fbService || !fbLegacy || !fbClient || !surfaceRoot || !surfaceClient) {
        result.status = MetaClasses;
        return;
    }

    auto *surface = copyService("IOSurfaceRoot", 2ULL * 1000000000ULL);
    result.iosurface_root_published = surface && surface->getMetaClass() == surfaceRoot;
    if (result.iosurface_root_published)
        exerciseSurface(result, surface, surfaceClient);
    else
        result.status = SurfacePublication;
    OSSafeReleaseNULL(surface);
    if (!result.status)
        exerciseDisplay(result, provider, fbClient);
}

void runUnifiedProbe(void *context, wait_result_t)
{
    auto *provider = static_cast<IOService *>(context);
    auto &result = sagit_m8_pre_unified_result;
    exerciseUnified(result, provider);
    provider->release();
    sagit_m8_pre_unified_checkpoint(&result);
    thread_terminate(current_thread());
}
} // namespace

class SagitM8PreUnifiedProbe final : public IOService {
    OSDeclareDefaultStructors(SagitM8PreUnifiedProbe)

public:
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(SagitM8PreUnifiedProbe, IOService)

bool SagitM8PreUnifiedProbe::start(IOService *provider)
{
    static volatile UInt32 started;
    if (!IOService::start(provider) || !OSCompareAndSwap(0, 1, &started))
        return false;
    thread_t thread = THREAD_NULL;
    provider->retain();
    if (kernel_thread_start(runUnifiedProbe, provider, &thread) != KERN_SUCCESS) {
        provider->release();
        sagit_m8_pre_unified_result.status = ThreadLaunch;
        sagit_m8_pre_unified_checkpoint(&sagit_m8_pre_unified_result);
        return false;
    }
    thread_deallocate(thread);
    return true;
}
