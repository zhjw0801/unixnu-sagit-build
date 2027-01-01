// QEMU-only Consumer Control probe using the source IOHID stack.
#include <IOKit/IOLib.h>
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/hid/IOHIDInterface.h>
#include <kern/thread.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>

#include "IOHIDEventServiceQueue.h"
#include "SagitButtonEventService.h"
#include "SagitButtonsDevice.h"

struct __attribute__((packed)) SagitM8PreButtonsResult {
    uint32_t magic = 0x4d384254U;
    uint32_t version = 1;
    uint32_t status = 0;
    uint32_t device_started = 0;
    uint32_t interface_found = 0;
    uint32_t service_started = 0;
    uint32_t elements_count = 0;
    uint32_t registry_matched = 0;
    uint32_t wrong_usage_rejected = 0;
    uint32_t client_opened = 0;
    uint32_t client_closed = 0;
    uint32_t registry_cleaned = 0;
    uint32_t events_received = 0;
    uint32_t events_enqueued = 0;
    uint32_t payload_bytes_ok = 0;
    uint32_t update_calls_ok = 0;
    uint32_t force_release_ok = 0;
    uint16_t event_pages[16] = {};
    uint16_t event_usages[16] = {};
    uint8_t event_downs[16] = {};
};
static_assert(sizeof(SagitM8PreButtonsResult) == 148);

extern "C" __attribute__((noinline)) void
sagit_m8_pre_buttons_checkpoint(const SagitM8PreButtonsResult *result)
{
    __asm__ volatile("" : : "r"(result) : "memory");
}

namespace {
enum Stage : uint32_t {
    DeviceSetup = 1, DeviceStart, InterfaceDiscovery, ServiceSetup, ServiceStart,
    ReportElements, RegistryMatch, WrongUsage, ClientStart, QueuePrepare,
    ClientOpen, Callback, Payload, Enqueue, Update, ForceRelease,
    EventCount, ClientClose, QueueComplete, ServiceTerminate, DeviceTerminate,
    RegistryCleanup, ThreadLaunch,
};

struct Consumer {
    SagitM8PreButtonsResult &result;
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
    const auto index = result.events_received;
    if (target != consumer.client || sender != consumer.service || !event ||
        event->getType() != kIOHIDEventTypeKeyboard || index >= 16) {
        result.status = Callback;
        return;
    }
    const auto page = event->getIntegerValue(kIOHIDEventFieldKeyboardUsagePage);
    const auto usage = event->getIntegerValue(kIOHIDEventFieldKeyboardUsage);
    const auto down = event->getIntegerValue(kIOHIDEventFieldKeyboardDown);
    if (page != 0x0c || usage < 0 || usage > UINT16_MAX || (down != 0 && down != 1)) {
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
    ++result.payload_bytes_ok;
    if (!consumer.queue->enqueueEvent(event)) {
        result.status = Enqueue;
        return;
    }
    ++result.events_enqueued;
    result.event_pages[index] = static_cast<uint16_t>(page);
    result.event_usages[index] = static_cast<uint16_t>(usage);
    result.event_downs[index] = static_cast<uint8_t>(down);
    ++result.events_received;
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
    result.registry_matched = found == consumer.service;
    OSSafeReleaseNULL(found);
    if (!result.registry_matched) {
        result.status = RegistryMatch;
        return;
    }

    auto *wrong = OSDictionary::withDictionary(query);
    auto *usage = OSNumber::withNumber(0x02, 32);
    if (wrong && usage && wrong->setObject("PrimaryUsage", usage)) {
        auto *unexpected = IOService::copyMatchingService(wrong);
        result.wrong_usage_rejected = unexpected == nullptr;
        OSSafeReleaseNULL(unexpected);
    }
    OSSafeReleaseNULL(usage);
    OSSafeReleaseNULL(wrong);
    if (!result.wrong_usage_rejected)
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
    if (result.events_received != 6) {
        result.status = EventCount;
        return;
    }
    result.force_release_ok = consumer.service->forceRelease(tick * 9);
    if (!result.force_release_ok && !result.status)
        result.status = ForceRelease;
    if (result.status)
        return;
    if (result.events_received != 8) {
        result.status = EventCount;
        return;
    }
    for (unsigned step = 8; step < 10; ++step) {
        const bool updated = consumer.service->update(tick * (step + 2), powerDown, upPressed, 0, step);
        if (!updated && !result.status)
            result.status = Update;
        if (result.status)
            return;
        if (result.events_received != 8) {
            result.status = EventCount;
            return;
        }
    }
    result.update_calls_ok = 1;
}

void exerciseQueue(Consumer &consumer)
{
    auto &result = consumer.result;
    consumer.queue = IOHIDEventServiceQueue::withCapacity(consumer.client, 4096);
    auto *memory = consumer.queue ? consumer.queue->getMemoryDescriptor() : nullptr;
    if (!memory || memory->prepare() != kIOReturnSuccess) {
        result.status = QueuePrepare;
    } else {
        if (consumer.service->open(consumer.client, 0, &consumer, receive)) {
            result.client_opened = 1;
            driveButtons(consumer);
            consumer.service->close(consumer.client);
            result.client_closed = !consumer.service->isOpen(consumer.client);
            if (!result.client_closed && !result.status)
                result.status = ClientClose;
        } else {
            result.status = ClientOpen;
        }
        if (memory->complete() != kIOReturnSuccess && !result.status)
            result.status = QueueComplete;
    }
    OSSafeReleaseNULL(consumer.queue);
}

void runButtonsProbe(void *, wait_result_t)
{
    SagitM8PreButtonsResult result;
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
        if (!(result.device_started = device->start(resources))) {
            result.status = DeviceStart;
            break;
        }
        interface = findInterface(device);
        if (!interface) {
            result.status = InterfaceDiscovery;
            break;
        }
        result.interface_found = 1;
        service = new SagitButtonEventService;
        if (!service || !service->init() || !(serviceAttached = service->attach(interface))) {
            result.status = ServiceSetup;
            break;
        }
        if (!(result.service_started = service->start(interface))) {
            result.status = ServiceStart;
            break;
        }
        auto *elements = service->getReportElements();
        result.elements_count = elements ? elements->getCount() : 0;
        if (!result.elements_count) {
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
        exerciseQueue(consumer);
        client->stop(service);
    } while (false);

    if (clientAttached)
        client->detach(service);
    OSSafeReleaseNULL(client);
    if (result.service_started) {
        if (!service->terminate(kIOServiceSynchronous) && !result.status)
            result.status = ServiceTerminate;
    } else if (serviceAttached) {
        service->detach(interface);
    }
    OSSafeReleaseNULL(service);
    OSSafeReleaseNULL(interface);
    if (result.device_started) {
        if (!device->terminate() && !result.status)
            result.status = DeviceTerminate;
    } else if (deviceAttached) {
        device->detach(resources);
    }
    OSSafeReleaseNULL(device);
    if (query) {
        auto *remaining = IOService::copyMatchingService(query);
        result.registry_cleaned = remaining == nullptr;
        OSSafeReleaseNULL(remaining);
        OSSafeReleaseNULL(query);
        if (!result.registry_cleaned && !result.status)
            result.status = RegistryCleanup;
    }
    sagit_m8_pre_buttons_checkpoint(&result);
    thread_terminate(current_thread());
}
}

class SagitM8PreButtonsProbe final : public IOService {
    OSDeclareDefaultStructors(SagitM8PreButtonsProbe)

public:
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(SagitM8PreButtonsProbe, IOService)

bool SagitM8PreButtonsProbe::start(IOService *provider)
{
    if (!IOService::start(provider))
        return false;
    thread_t thread = THREAD_NULL;
    if (kernel_thread_start(runButtonsProbe, nullptr, &thread) != KERN_SUCCESS) {
        SagitM8PreButtonsResult result;
        result.status = ThreadLaunch;
        sagit_m8_pre_buttons_checkpoint(&result);
        return false;
    }
    thread_deallocate(thread);
    return true;
}
