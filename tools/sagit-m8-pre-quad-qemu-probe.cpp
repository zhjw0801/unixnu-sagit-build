// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU-only Wave 3 probe for simultaneous IOSurface, display, button and touchscreen services.
#include "OriginalMobileFramebufferABI_20H392.h"

#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/hid/IOHIDUsageTables.h>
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
#include "SagitTouchEventService.h"

extern "C" IOService *sagit_native_mobile_display_create_for_dimensions(uint32_t, uint32_t);
extern "C" int sagit_digitizer_begin();
extern "C" bool sagit_digitizer_ready();
extern "C" int sagit_digitizer_submit(const uint8_t *, size_t, void *);
extern "C" void sagit_digitizer_end();

const OSMetaClass *const IOMobileFramebuffer::metaClass = &IOMobileFramebuffer::gMetaClass;

// Keep this little-endian wire layout in sync with RESULT in the QEMU runner.
struct __attribute__((packed)) SagitM8PreQuadResult {
    uint32_t magic = 0x4d385144U;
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
    uint32_t surf_registry_coexisted = 0;
    uint32_t surf_uc_terminated = 0;
    uint32_t surf_registry_cleaned = 0;
    uint32_t fb_uc_terminated = 0;
    uint32_t btn_device_registry_cleaned = 0;
    uint32_t touch_begin_rc = static_cast<uint32_t>(SAGIT_HID_ERR_NO_SINK);
    uint32_t touch_digitizer_ready = 0;
    uint32_t touch_interface_found = 0;
    uint32_t touch_service_started = 0;
    uint32_t touch_provider_match = 0;
    uint32_t touch_registry_matched = 0;
    uint32_t touch_wrong_usage_rejected = 0;
    uint32_t hid_services_distinct = 0;
    uint32_t coexisted_all_four = 0;
    uint32_t touch_client_opened = 0;
    uint32_t touch_client_closed = 0;
    uint32_t touch_frames_submitted = 0;
    uint32_t touch_events_received = 0;
    uint32_t touch_events_enqueued = 0;
    uint32_t touch_payload_bytes_ok = 0;
    uint32_t touch_registry_cleaned = 0;
    uint32_t touch_digitizer_stopped = 0;
    uint32_t touch_device_registry_cleaned = 0;
    uint32_t touch_interface_registry_cleaned = 0;
    uint32_t touch_submit_rc = static_cast<uint32_t>(SAGIT_HID_ERR_NO_SINK);
    uint16_t event_pages[16] = {};
    uint16_t event_usages[16] = {};
    uint8_t event_downs[16] = {};
    uint8_t touch_types[4] = {};
    uint8_t touch_children[4] = {};
    uint8_t touch_active[4] = {};
};
static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);
static_assert(sizeof(SagitM8PreQuadResult) == 424);

// The observer can also read the partial result if XNU stops on a panic.
extern "C" {
SagitM8PreQuadResult sagit_m8_pre_quad_result;
}

extern "C" __attribute__((noinline)) void
sagit_m8_pre_quad_checkpoint(const SagitM8PreQuadResult *result)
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
    TouchBegin, TouchInterfaceDiscovery, TouchServiceSetup, TouchServiceStart, TouchRegistryMatch,
    TouchWrongUsage, Coexistence, TouchClientStart, TouchQueuePrepare, TouchClientOpen,
    TouchCallback, TouchSubmit, TouchEventCount, TouchEnqueue, TouchPayload, TouchClientClose,
    TouchQueueComplete, TouchServiceTerminate, TouchRegistryCleanup, SurfaceRootTerminate,
    SurfaceRootRegistryCleanup,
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
    SagitM8PreQuadResult &result;
    IOService *client;
    SagitButtonEventService *service;
    IOHIDEventServiceQueue *queue;
};

struct LiveServices {
    IOService *surface;
    IOService *display;
    SagitButtonEventService *buttons;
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

OSDictionary *matchingHID(unsigned pageValue, unsigned usageValue)
{
    auto *query = IOService::serviceMatching("IOHIDEventService");
    auto *page = OSNumber::withNumber(pageValue, 32);
    auto *usage = OSNumber::withNumber(usageValue, 32);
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

IOHIDInterface *copyTouchInterface()
{
    auto *query = IOService::serviceMatching("IOHIDInterface");
    auto *interfaces = query ? IOService::getMatchingServices(query) : nullptr;
    OSSafeReleaseNULL(query);
    IOHIDInterface *found = nullptr;
    if (interfaces) {
        while (auto *entry = interfaces->getNextObject()) {
            auto *interface = OSDynamicCast(IOHIDInterface, entry);
            auto *provider = interface ? interface->getProvider() : nullptr;
            if (provider && provider->metaCast("SagitDigitizer") && !interface->isInactive()) {
                interface->retain();
                found = interface;
                break;
            }
        }
        interfaces->release();
    }
    return found;
}

void checkCoexistence(SagitM8PreQuadResult &result, const LiveServices &live,
                      SagitTouchEventService *touch, OSDictionary *touchQuery)
{
    auto *buttonsQuery = matchingHID(kHIDPage_Consumer, kHIDUsage_Csmr_ConsumerControl);
    auto *wrongQuery = matchingHID(kHIDPage_Digitizer, kHIDUsage_Dig_TouchPad);
    auto *buttons = buttonsQuery ? IOService::copyMatchingService(buttonsQuery) : nullptr;
    auto *screen = IOService::copyMatchingService(touchQuery);
    auto *wrong = wrongQuery ? IOService::copyMatchingService(wrongQuery) : nullptr;
    auto *surface = copyService("IOSurfaceRoot");
    auto *display = copyService("IOMobileFramebuffer");
    result.hid_services_distinct = buttons && screen && buttons != screen;
    result.touch_registry_matched = screen == touch;
    result.touch_wrong_usage_rejected = wrongQuery && !wrong;
    result.surf_registry_coexisted = surface == live.surface;
    result.fb_coexisted_with_buttons = display == live.display && buttons == live.buttons;
    result.coexisted_all_four = result.hid_services_distinct && result.touch_registry_matched &&
        result.touch_wrong_usage_rejected && result.surf_registry_coexisted &&
        result.fb_coexisted_with_buttons;
    if (!result.coexisted_all_four) {
        result.status = !result.touch_registry_matched ? TouchRegistryMatch :
            !result.touch_wrong_usage_rejected ? TouchWrongUsage : Coexistence;
    }
    OSSafeReleaseNULL(display);
    OSSafeReleaseNULL(surface);
    OSSafeReleaseNULL(wrong);
    OSSafeReleaseNULL(screen);
    OSSafeReleaseNULL(buttons);
    OSSafeReleaseNULL(wrongQuery);
    OSSafeReleaseNULL(buttonsQuery);
}

struct TouchConsumer {
    SagitM8PreQuadResult &result;
    IOService *client;
    SagitTouchEventService *service;
    IOHIDEventServiceQueue *queue = nullptr;
    OSData *payload = nullptr;
    AbsoluteTime timestamp = 0;
};

void receiveTouch(OSObject *target, OSObject *sender, void *context, OSObject *value, IOOptionBits)
{
    auto &consumer = *static_cast<TouchConsumer *>(context);
    auto &result = consumer.result;
    auto *event = OSDynamicCast(IOHIDEvent, value);
    if (result.status)
        return;
    const auto index = result.touch_events_received;
    if (target != consumer.client || sender != consumer.service || consumer.payload || !event ||
        event->getType() != kIOHIDEventTypeDigitizer ||
        event->getTimeStamp() != consumer.timestamp ||
        index >= sizeof(result.touch_types)) {
        result.status = TouchCallback;
        return;
    }
    ++result.touch_events_received;
    auto *children = event->getChildren();
    const unsigned count = children ? children->getCount() : 0;
    result.touch_types[index] = static_cast<uint8_t>(event->getType());
    result.touch_children[index] = static_cast<uint8_t>(count);
    result.touch_active[index] = static_cast<uint8_t>(event->getIntegerValue(kIOHIDEventFieldDigitizerTouch));
    constexpr unsigned childCounts[] = {2, 2, 2, 1};
    constexpr unsigned slots[][2] = {{2, 8}, {2, 8}, {2, 8}, {8, 0}};
    constexpr unsigned active[][2] = {{1, 1}, {1, 1}, {0, 1}, {0, 0}};
    if (event->getIntegerValue(kIOHIDEventFieldDigitizerCollection) != 1 ||
        count != childCounts[index] || result.touch_active[index] != (index < 3)) {
        result.status = TouchCallback;
        return;
    }
    for (unsigned child = 0; child < count; ++child) {
        auto *finger = OSDynamicCast(IOHIDEvent, children->getObject(child));
        if (!finger || finger->getType() != kIOHIDEventTypeDigitizer ||
            finger->getIntegerValue(kIOHIDEventFieldDigitizerIndex) != slots[index][child] ||
            finger->getIntegerValue(kIOHIDEventFieldDigitizerTouch) != active[index][child]) {
            result.status = TouchCallback;
            return;
        }
    }
    consumer.payload = event->createBytes();
    if (!consumer.payload || consumer.payload->getLength() != event->getLength()) {
        result.status = TouchPayload;
        return;
    }
    if (!consumer.queue->enqueueEvent(event)) {
        result.status = TouchEnqueue;
        return;
    }
    ++result.touch_events_enqueued;
}

int submitTouch(const uint8_t *bytes, size_t length, void *context)
{
    auto &consumer = *static_cast<TouchConsumer *>(context);
    uint8_t report[SAGIT_HID_DIGITIZER_REPORT_BYTES];
    if (length != sizeof(report))
        return SAGIT_HID_ERR_INVALID;
    const int rc = sagit_digitizer_submit(bytes, length, nullptr);
    if (rc != SAGIT_HID_OK)
        return rc;
    memcpy(report, bytes, sizeof(report));
    return consumer.service->submit(consumer.timestamp, report) ? SAGIT_HID_OK : SAGIT_HID_ERR_NO_SINK;
}

void driveTouch(TouchConsumer &consumer)
{
    auto &result = consumer.result;
    sagit_hid_delivery_state state = {};
    sagit_hid_digitizer_frame frame = {};
    sagit_hid_digitizer_report report = {};
    frame.max_x = 1079;
    frame.max_y = 1919;

    for (unsigned step = 0; step < 5; ++step) {
        if (step == 1) {
            frame.contacts[2] = {true, 100, 320, 9, 10};
            frame.contacts[8] = {true, 900, 1600, 11, 13};
        } else if (step == 2) {
            frame.contacts[2].x = 200;
            frame.contacts[8].y = 1919;
        } else if (step == 3) {
            frame.contacts[2].active = false;
        } else if (step == 4) {
            frame.contacts[8].active = false;
        }
        consumer.timestamp = frame.scan_time_ns = (step + 1) * 10000000ULL;
        const int rc = sagit_hid_delivery_send(&state, &frame, submitTouch, &consumer, &report);
        result.touch_submit_rc = static_cast<uint32_t>(rc);
        if (rc != SAGIT_HID_OK && !result.status)
            result.status = TouchSubmit;
        if (result.status)
            break;
        ++result.touch_frames_submitted;
        if (result.touch_events_received != step || result.touch_events_enqueued != step ||
            (consumer.payload != nullptr) != (step != 0)) {
            result.status = TouchEventCount;
            break;
        }
        uint8_t packet[512];
        UInt32 size = sizeof(packet);
        const bool dequeued = consumer.queue->dequeue(packet, &size);
        if (dequeued != (step != 0) || consumer.queue->peek() ||
            (dequeued && (size != consumer.payload->getLength() ||
                          memcmp(packet, consumer.payload->getBytesNoCopy(), size) != 0))) {
            result.status = TouchPayload;
            break;
        }
        if (dequeued)
            ++result.touch_payload_bytes_ok;
        OSSafeReleaseNULL(consumer.payload);
    }
    OSSafeReleaseNULL(consumer.payload);
    if (!result.status && (sagit_hid_delivery_held(&state) || sagit_hid_delivery_releasing(&state)))
        result.status = TouchEventCount;
}

void exerciseTouchQueue(TouchConsumer &consumer, const LiveServices &live, OSDictionary *query)
{
    auto &result = consumer.result;
    consumer.queue = IOHIDEventServiceQueue::withCapacity(consumer.client, 4096);
    auto *memory = consumer.queue ? consumer.queue->getMemoryDescriptor() : nullptr;
    if (!memory || memory->prepare() != kIOReturnSuccess) {
        result.status = TouchQueuePrepare;
    } else {
        if (consumer.service->open(consumer.client, 0, &consumer, receiveTouch)) {
            result.touch_client_opened = 1;
            checkCoexistence(result, live, consumer.service, query);
            if (!result.status)
                driveTouch(consumer);
            consumer.service->close(consumer.client);
            result.touch_client_closed = !consumer.service->isOpen(consumer.client);
            if (!result.touch_client_closed && !result.status)
                result.status = TouchClientClose;
        } else {
            result.status = TouchClientOpen;
        }
        if (memory->complete() != kIOReturnSuccess && !result.status)
            result.status = TouchQueueComplete;
    }
    OSSafeReleaseNULL(consumer.queue);
}

void exerciseTouch(SagitM8PreQuadResult &result, const LiveServices &live)
{
    auto *query = matchingHID(kHIDPage_Digitizer, kHIDUsage_Dig_TouchScreen);
    IOHIDInterface *interface = nullptr;
    SagitTouchEventService *service = nullptr;
    IOService *client = nullptr;
    bool clientAttached = false;
    bool serviceAttached = false;
    const int begin = sagit_digitizer_begin();
    result.touch_begin_rc = static_cast<uint32_t>(begin);
    do {
        result.touch_digitizer_ready = sagit_digitizer_ready();
        if (begin != SAGIT_HID_OK || !result.touch_digitizer_ready) {
            result.status = TouchBegin;
            break;
        }
        interface = copyTouchInterface();
        if (!(result.touch_interface_found = interface != nullptr)) {
            result.status = TouchInterfaceDiscovery;
            break;
        }
        service = new SagitTouchEventService;
        if (!service || !service->init() || !(serviceAttached = service->attach(interface))) {
            result.status = TouchServiceSetup;
            break;
        }
        if (!(result.touch_service_started = service->start(interface))) {
            result.status = TouchServiceStart;
            break;
        }
        result.touch_provider_match = service->getProvider() == interface;
        auto *matched = query ? IOService::waitForMatchingService(query, 2ULL * 1000000000) : nullptr;
        result.touch_registry_matched = matched == service;
        OSSafeReleaseNULL(matched);
        if (!result.touch_provider_match || !result.touch_registry_matched) {
            result.status = TouchRegistryMatch;
            break;
        }
        client = new IOService;
        if (!client || !client->init() || !(clientAttached = client->attach(service)) ||
            !client->start(service)) {
            result.status = TouchClientStart;
            break;
        }
        TouchConsumer consumer{result, client, service};
        exerciseTouchQueue(consumer, live, query);
        client->stop(service);
    } while (false);

    if (clientAttached)
        client->detach(service);
    OSSafeReleaseNULL(client);
    if (result.touch_service_started) {
        if (!service->terminate(kIOServiceSynchronous) && !service->isInactive() && !result.status)
            result.status = TouchServiceTerminate;
    } else if (serviceAttached) {
        service->detach(interface);
    }
    OSSafeReleaseNULL(service);
    OSSafeReleaseNULL(interface);
    if (begin == SAGIT_HID_OK)
        sagit_digitizer_end();
    result.touch_digitizer_stopped = !sagit_digitizer_ready();

    auto *remaining = query ? IOService::copyMatchingService(query) : nullptr;
    auto *remainingDevice = copyService("SagitDigitizer");
    auto *remainingInterface = copyTouchInterface();
    result.touch_registry_cleaned = query && !remaining;
    result.touch_device_registry_cleaned = !remainingDevice;
    result.touch_interface_registry_cleaned = !remainingInterface;
    OSSafeReleaseNULL(remainingInterface);
    OSSafeReleaseNULL(remainingDevice);
    OSSafeReleaseNULL(remaining);
    OSSafeReleaseNULL(query);
    if ((!result.touch_registry_cleaned || !result.touch_digitizer_stopped ||
         !result.touch_device_registry_cleaned || !result.touch_interface_registry_cleaned) &&
        !result.status)
        result.status = TouchRegistryCleanup;
}

void exerciseQueue(Consumer &consumer, const LiveServices &live)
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
            if (!result.status)
                exerciseTouch(result, live);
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

void exerciseButtons(SagitM8PreQuadResult &result, IOService *surface, IOService *display)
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
        query = matchingHID(kHIDPage_Consumer, kHIDUsage_Csmr_ConsumerControl);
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
        exerciseQueue(consumer, {surface, display, service});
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
    auto *remaining = query ? IOService::copyMatchingService(query) : nullptr;
    auto *remainingDevice = copyService("SagitButtonsDevice");
    result.btn_registry_cleaned = query && !remaining;
    result.btn_device_registry_cleaned = !remainingDevice;
    OSSafeReleaseNULL(remainingDevice);
    OSSafeReleaseNULL(remaining);
    OSSafeReleaseNULL(query);
    if ((!result.btn_registry_cleaned || !result.btn_device_registry_cleaned) && !result.status)
        result.status = RegistryCleanup;
}

IOUserClient *openSurface(SagitM8PreQuadResult &result, IOService *surface, const OSMetaClass *meta)
{
    IOUserClient *client = nullptr;
    const IOReturn open = surface->newUserClient(kernel_task, nullptr, 0, nullptr, &client);
    result.surf_uc_open_rc = static_cast<uint32_t>(open);
    if (open != kIOReturnSuccess || !client) {
        result.status = SurfaceOpen;
        OSSafeReleaseNULL(client);
        return nullptr;
    }
    result.surf_uc_meta_match = client->getMetaClass() == meta;
    result.surf_uc_provider_match = client->getProvider() == surface;
    if (!result.surf_uc_meta_match || !result.surf_uc_provider_match)
        result.status = SurfaceIdentity;
    return client;
}

void closeSurface(SagitM8PreQuadResult &result, IOUserClient *client)
{
    result.surf_uc_close_rc = static_cast<uint32_t>(client->clientClose());
    if (result.surf_uc_close_rc != kIOReturnSuccess && !result.status)
        result.status = SurfaceClose;
    client->terminate(kIOServiceSynchronous);
    result.surf_uc_terminated = client->isInactive();
    if (!result.surf_uc_terminated && !result.status)
        result.status = SurfaceTerminate;
    client->release();
}

IOUserClient *openFramebufferClient(SagitM8PreQuadResult &result, IOService *framebuffer,
                                    const OSMetaClass *meta)
{
    IOUserClient *client = nullptr;
    const IOReturn open = framebuffer->newUserClient(kernel_task, nullptr, 0, nullptr, &client);
    result.fb_uc_open_rc = static_cast<uint32_t>(open);
    if (open != kIOReturnSuccess || !client) {
        result.status = FramebufferOpen;
        OSSafeReleaseNULL(client);
        return nullptr;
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
    return client;
}

void closeFramebufferClient(SagitM8PreQuadResult &result, IOUserClient *client)
{
    result.fb_uc_close_rc = static_cast<uint32_t>(client->clientClose());
    if (result.fb_uc_close_rc != kIOReturnSuccess && !result.status)
        result.status = FramebufferClose;
    client->terminate(kIOServiceSynchronous);
    result.fb_uc_terminated = client->isInactive();
    if (!result.fb_uc_terminated && !result.status)
        result.status = FramebufferTerminate;
    client->release();
}

void exerciseDisplay(SagitM8PreQuadResult &result, IOService *provider, const OSMetaClass *meta,
                     IOService *surface)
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
    auto *client = result.status ? nullptr : openFramebufferClient(result, matched, meta);
    if (!result.status)
        exerciseButtons(result, surface, service);
    if (client)
        closeFramebufferClient(result, client);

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

void exerciseQuad(SagitM8PreQuadResult &result, IOService *provider)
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
    if (!result.iosurface_root_published) {
        result.status = SurfacePublication;
        OSSafeReleaseNULL(surface);
        return;
    }
    auto *client = openSurface(result, surface, surfaceClient);
    if (!result.status)
        exerciseDisplay(result, provider, fbClient, surface);
    if (client)
        closeSurface(result, client);
    if (!surface->terminate(kIOServiceSynchronous) && !surface->isInactive() && !result.status)
        result.status = SurfaceRootTerminate;
    surface->release();
    auto *remaining = copyService("IOSurfaceRoot");
    result.surf_registry_cleaned = !remaining;
    OSSafeReleaseNULL(remaining);
    if (!result.surf_registry_cleaned && !result.status)
        result.status = SurfaceRootRegistryCleanup;
}

void runQuadProbe(void *context, wait_result_t)
{
    auto *provider = static_cast<IOService *>(context);
    auto &result = sagit_m8_pre_quad_result;
    exerciseQuad(result, provider);
    provider->release();
    sagit_m8_pre_quad_checkpoint(&result);
    thread_terminate(current_thread());
}
} // namespace

class SagitM8PreQuadProbe final : public IOService {
    OSDeclareDefaultStructors(SagitM8PreQuadProbe)

public:
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(SagitM8PreQuadProbe, IOService)

bool SagitM8PreQuadProbe::start(IOService *provider)
{
    static volatile UInt32 started;
    if (!IOService::start(provider) || !OSCompareAndSwap(0, 1, &started))
        return false;
    thread_t thread = THREAD_NULL;
    provider->retain();
    if (kernel_thread_start(runQuadProbe, provider, &thread) != KERN_SUCCESS) {
        provider->release();
        sagit_m8_pre_quad_result.status = ThreadLaunch;
        sagit_m8_pre_quad_checkpoint(&sagit_m8_pre_quad_result);
        return false;
    }
    thread_deallocate(thread);
    return true;
}
