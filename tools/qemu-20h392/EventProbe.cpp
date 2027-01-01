// QEMU only. Compare the event callback, the shared queue and its consumer
// for synthetic or previously recorded contact frames.
#include <IOKit/IOLib.h>
#include <IOKit/IODataQueueShared.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/hid/IOHIDUsageTables.h>
#include <libkern/c++/OSNumber.h>
#include <kern/thread.h>
#include "SagitTouchEventService.h"
#include "IOHIDEventServiceQueue.h"

#ifdef SAGIT_CAPTURED_TRACE
#include "TouchTrace.hpp"
#endif

extern "C" {
int sagit_digitizer_begin(void);
void sagit_digitizer_end(void);
bool sagit_digitizer_ready(void);
int sagit_digitizer_submit(const uint8_t *, size_t, void *);
}

struct VMEvent {
    uint64_t device, interface, service, client;
    uint64_t frame, callbacks, status, finished;
    const void *snapshot;
    uint64_t snapshotBytes;
};

constexpr UInt32 queueCapacity = 4096;
struct QueueBuffers {
    uint8_t snapshot[DATA_QUEUE_MEMORY_HEADER_SIZE + queueCapacity];
    uint8_t packet[queueCapacity];
};

extern "C" __attribute__((noinline)) void
sagit_vm_event_checkpoint(const VMEvent *event, const void *payload, uint64_t length)
{
    __asm__ volatile("" : : "r"(event), "r"(payload), "r"(length) : "memory");
}

struct Consumer {
    VMEvent result;
    IOService *client;
    SagitTouchEventService *service;
    OSData *payload;
    IOHIDEventServiceQueue *queue;
};

static void receive(OSObject *target, OSObject *sender, void *context, OSObject *value, IOOptionBits)
{
    auto &consumer = *static_cast<Consumer *>(context);
    auto *event = OSDynamicCast(IOHIDEvent, value);
    if (target != consumer.client || sender != consumer.service || !event || consumer.payload ||
        event->getType() != kIOHIDEventTypeDigitizer) {
        consumer.result.status = 5;
        return;
    }
    consumer.payload = event->createBytes();
    if (!consumer.payload || consumer.payload->getLength() != event->getLength()) {
        consumer.result.status = 6;
        return;
    }
    if (!consumer.queue->enqueueEvent(event)) {
        consumer.result.status = 12;
        return;
    }
    ++consumer.result.callbacks;
}

static void sendFrames(Consumer &consumer, IOMemoryDescriptor *memory, QueueBuffers &buffers)
{
    sagit_hid_delivery_state state = {};
    sagit_hid_digitizer_frame frame = {};
    sagit_hid_digitizer_report report = {};
    auto &result = consumer.result;
#ifdef SAGIT_CAPTURED_TRACE
    constexpr unsigned count = sizeof(kCapturedFrames) / sizeof(kCapturedFrames[0]);
#else
    constexpr unsigned count = 10;
    frame.max_x = 1079;
    frame.max_y = 1919;
#endif
    for (unsigned i = 0; i < count; ++i) {
#ifdef SAGIT_CAPTURED_TRACE
        frame = kCapturedFrames[i];
#else
        // Sparse slots, edge, partial lift, full capacity, forced release.
        if (i == 1) {
            frame.contacts[2] = {true, 100, 320, 9, 10};
            frame.contacts[8] = {true, 900, 1600, 11, 13};
        } else if (i == 2) {
            frame.contacts[2].x = 200;
            frame.contacts[8].y = 1919;
        } else if (i == 3) {
            frame.contacts[2].active = false;
        } else if (i == 4) {
            frame.contacts[8].active = false;
        } else if (i == 6) {
            for (unsigned j = 0; j < SAGIT_HID_MAX_CONTACTS; ++j) {
                auto &p = frame.contacts[j];
                p.active = true;
                p.x = static_cast<uint16_t>(j * 111);
                p.y = static_cast<uint16_t>(j * 200);
            }
        } else if (i == 7) {
            frame.contacts[9].x = frame.max_x;
        } else if (i == 8) {
            sagit_hid_delivery_release(&state);
        } else if (i == 9) {
            memset(frame.contacts, 0, sizeof(frame.contacts));
        }
        frame.scan_time_ns = (i + 1) * 10000000ULL;
#endif
        int rc = sagit_hid_delivery_send(&state, &frame, sagit_digitizer_submit, nullptr, &report);
        if (rc != SAGIT_HID_OK || result.status) {
            if (!result.status)
                result.status = 7;
            break;
        }
        // The report action is synchronous. Save just the public ring before
        // dequeue advances its head, omitting the notification appendix.
        if (memory->readBytes(0, buffers.snapshot, sizeof(buffers.snapshot)) != sizeof(buffers.snapshot)) {
            result.status = 13;
            break;
        }
        result.snapshot = buffers.snapshot;
        result.snapshotBytes = sizeof(buffers.snapshot);
        UInt32 size = sizeof(buffers.packet);
        bool received = consumer.queue->dequeue(buffers.packet, &size);
        if (received != (consumer.payload != nullptr) || consumer.queue->peek() ||
            (received && (size != consumer.payload->getLength() ||
                          memcmp(buffers.packet, consumer.payload->getBytesNoCopy(), size)))) {
            result.status = 14;
            break;
        }
        ++result.frame;
        if (consumer.payload) {
            sagit_vm_event_checkpoint(&result, buffers.packet, size);
            OSSafeReleaseNULL(consumer.payload);
        } else {
            sagit_vm_event_checkpoint(&result, nullptr, 0);
        }
        IOSleep(1);
    }
    OSSafeReleaseNULL(consumer.payload);
    result.snapshot = nullptr;
    result.snapshotBytes = 0;
    if (!result.status && (sagit_hid_delivery_held(&state) || sagit_hid_delivery_releasing(&state)))
        result.status = 8;
}

static void exerciseQueue(Consumer &consumer)
{
    auto &result = consumer.result;
    consumer.queue = IOHIDEventServiceQueue::withCapacity(consumer.client, queueCapacity);
    auto *memory = consumer.queue ? consumer.queue->getMemoryDescriptor() : nullptr;
    auto *buffers = static_cast<QueueBuffers *>(IOMallocData(sizeof(QueueBuffers)));
    if (!memory || !buffers || memory->getLength() < sizeof(buffers->snapshot) ||
        memory->prepare() != kIOReturnSuccess) {
        result.status = 15;
    } else {
        if (consumer.service->open(consumer.client, 0, &consumer, receive)) {
            sendFrames(consumer, memory, *buffers);
            consumer.service->close(consumer.client);
            if (consumer.service->isOpen(consumer.client))
                result.status = 9;
        } else {
            result.status = 4;
        }
        if (memory->complete() != kIOReturnSuccess)
            result.status = 16;
    }
    if (buffers)
        IOFreeData(buffers, sizeof(QueueBuffers));
    OSSafeReleaseNULL(consumer.queue);
}

// Search the published event family by HID usage, without a Sagit class
// name, a registry ID or an address supplied by the producer.
static IOService *copyScreen(VMEvent &result)
{
    auto *query = IOService::serviceMatching("IOHIDEventService");
    auto *page = OSNumber::withNumber(kHIDPage_Digitizer, 32);
    auto *screen = OSNumber::withNumber(kHIDUsage_Dig_TouchScreen, 32);
    auto *pad = OSNumber::withNumber(kHIDUsage_Dig_TouchPad, 32);
    IOService *found = nullptr;
    if (!query || !page || !screen || !pad ||
        !query->setObject(kIOHIDDeviceUsagePageKey, page) ||
        !query->setObject(kIOHIDDeviceUsageKey, screen)) {
        result.status = 17;
    } else {
        found = IOService::waitForMatchingService(query, 2ULL * 1000000000);
        if (!found || found != sagit_digitizer_event_service()) {
            result.status = 18;
        } else if (!query->setObject("HIDDefaultBehavior", kOSBooleanTrue)) {
            result.status = 19;
        } else {
            auto *normal = IOService::copyMatchingService(query);
            if (normal != found)
                result.status = 20;
            OSSafeReleaseNULL(normal);
            if (!query->setObject(kIOHIDDeviceUsageKey, pad)) {
                result.status = 21;
            } else {
                auto *wrong = IOService::copyMatchingService(query);
                if (wrong)
                    result.status = 22;
                OSSafeReleaseNULL(wrong);
            }
        }
    }
    OSSafeReleaseNULL(pad);
    OSSafeReleaseNULL(screen);
    OSSafeReleaseNULL(page);
    OSSafeReleaseNULL(query);
    return found;
}

static void runEvents(void *, wait_result_t)
{
    Consumer consumer = {};
    auto &result = consumer.result;
    bool started = sagit_digitizer_begin() == SAGIT_HID_OK;
    auto *published = started ? copyScreen(result) : nullptr;
    auto *service = OSDynamicCast(SagitTouchEventService, published);
    auto *interface = service ? OSDynamicCast(IOHIDInterface, service->getProvider()) : nullptr;
    auto *device = interface ? interface->getProvider() : nullptr;
    if (result.status || !device || !device->metaCast("SagitDigitizer") || !sagit_digitizer_ready()) {
        if (!result.status)
            result.status = 1;
    } else {
        consumer.service = service;
        result.device = device->getRegistryEntryID();
        result.interface = interface->getRegistryEntryID();
        result.service = service->getRegistryEntryID();
        auto *client = new IOService;
        consumer.client = client;
        if (!client || !client->init() || !client->attach(service)) {
            result.status = 2;
        } else {
            if (!client->start(service)) {
                result.status = 3;
            } else {
                result.client = client->getRegistryEntryID();
                exerciseQueue(consumer);
                client->stop(service);
            }
            client->detach(service);
        }
        OSSafeReleaseNULL(client);
    }
    OSSafeReleaseNULL(published);
    if (started)
        sagit_digitizer_end();
    if (sagit_digitizer_ready())
        result.status = 10;
    result.finished = 1;
    sagit_vm_event_checkpoint(&result, nullptr, 0);
    thread_terminate(current_thread());
}

extern "C" void sagit_vm_start_events()
{
    thread_t thread = THREAD_NULL;
    if (kernel_thread_start(runEvents, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        VMEvent failed = {};
        failed.status = 11;
        sagit_vm_event_checkpoint(&failed, nullptr, 0);
    }
}
