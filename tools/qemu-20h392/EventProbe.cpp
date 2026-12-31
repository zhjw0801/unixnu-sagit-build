// QEMU only. Feed synthetic contact frames through the existing report writer
// and observe serialized events at the far side of IOHIDEventService::open.
#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include "SagitTouchEventService.h"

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
    ++consumer.result.callbacks;
}

static void sendFrames(Consumer &consumer)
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
        ++result.frame;
        if (consumer.payload) {
            sagit_vm_event_checkpoint(&result, consumer.payload->getBytesNoCopy(), consumer.payload->getLength());
            OSSafeReleaseNULL(consumer.payload);
        } else {
            sagit_vm_event_checkpoint(&result, nullptr, 0);
        }
        IOSleep(1);
    }
    OSSafeReleaseNULL(consumer.payload);
    if (!result.status && (sagit_hid_delivery_held(&state) || sagit_hid_delivery_releasing(&state)))
        result.status = 8;
}

static void runEvents(void *, wait_result_t)
{
    Consumer consumer = {};
    auto &result = consumer.result;
    bool started = sagit_digitizer_begin() == SAGIT_HID_OK;
    auto *service = started ? sagit_digitizer_event_service() : nullptr;
    auto *interface = service ? OSDynamicCast(IOHIDInterface, service->getProvider()) : nullptr;
    auto *device = interface ? interface->getProvider() : nullptr;
    if (!device || !device->metaCast("SagitDigitizer") || !sagit_digitizer_ready()) {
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
                if (service->open(client, 0, &consumer, receive)) {
                    sendFrames(consumer);
                    service->close(client);
                    if (service->isOpen(client))
                        result.status = 9;
                } else {
                    result.status = 4;
                }
                client->stop(service);
            }
            client->detach(service);
        }
        OSSafeReleaseNULL(client);
    }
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
