// An independent IOHIDEventService consumer for the RAM kernel. Compare the
// serialized queue payload against the actual IOHIDInterface report.
#include "SagitTouchObserver.h"
#include <IOKit/hid/IOHIDEventData.h>
#include <IOKit/IOLib.h>
#include <libkern/crypto/sha2.h>

struct TouchObservation {
    SagitTouchEventService *service;
    IOService *client;
    OSData *payload;
    uint64_t timestamp;
    unsigned frames;
    unsigned callbacks;
    unsigned mask;
    IOFixed x[SAGIT_HID_MAX_CONTACTS];
    IOFixed y[SAGIT_HID_MAX_CONTACTS];
    bool failed;
};

static TouchObservation observation;

static void receiveEvent(OSObject *target, OSObject *sender, void *context, OSObject *value, IOOptionBits)
{
    auto &state = *static_cast<TouchObservation *>(context);
    auto *event = OSDynamicCast(IOHIDEvent, value);
    if (target != state.client || sender != state.service || state.payload || !event ||
        event->getType() != kIOHIDEventTypeDigitizer) {
        state.failed = true;
        return;
    }
    state.payload = event->createBytes();
    if (!state.payload || state.payload->getLength() != event->getLength()) {
        state.failed = true;
        return;
    }
    ++state.callbacks;
}

extern "C" bool sagit_touch_observer_open(SagitTouchEventService *service)
{
    if (!service || observation.client)
        return false;
    auto *client = new IOService;
    if (!client || !client->init() || !client->attach(service)) {
        OSSafeReleaseNULL(client);
        return false;
    }
    observation = {};
    observation.client = client;
    observation.service = service;
    bool started = client->start(service);
    if (started && service->open(client, 0, &observation, receiveEvent)) {
        printf("sagit_event: open service=%llx receiver=%llx\n",
               service->getRegistryEntryID(), client->getRegistryEntryID());
        return true;
    }
    if (started)
        client->stop(service);
    client->detach(service);
    client->release();
    observation = {};
    return false;
}

extern "C" void sagit_touch_observer_close()
{
    auto &state = observation;
    if (!state.client)
        return;
    state.service->close(state.client);
    printf("sagit_event: close frames=%u callbacks=%u active=%x failed=%u\n",
           state.frames, state.callbacks, state.mask, state.failed || state.service->isOpen(state.client));
    state.client->stop(state.service);
    state.client->detach(state.service);
    OSSafeReleaseNULL(state.payload);
    OSSafeReleaseNULL(state.client);
    state = {};
}

static IOFixed expectedAxis(const uint8_t *src)
{
    return static_cast<IOFixed>((uint64_t(src[0] | (src[1] << 8)) * 65536) / 32767);
}

static bool verifyQueue(TouchObservation &state, AbsoluteTime timestamp, const uint8_t *report,
                        unsigned active, unsigned &changed)
{
    unsigned present = state.mask | active;
    if (!present)
        return !state.payload;
    if (!state.payload || timestamp <= state.timestamp)
        return false;
    auto length = state.payload->getLength();
    auto children = static_cast<unsigned>(__builtin_popcount(present));
    if (length != sizeof(IOHIDSystemQueueElement) + (1 + children) * sizeof(IOHIDDigitizerEventData))
        return false;
    auto *queue = static_cast<const IOHIDSystemQueueElement *>(state.payload->getBytesNoCopy());
    if (queue->timeStamp != timestamp || queue->senderID != state.service->getRegistryEntryID() ||
        queue->eventCount != children + 1 || queue->attributeLength)
        return false;
    auto *events = reinterpret_cast<const IOHIDDigitizerEventData *>(queue->payload);
    auto &parent = events[0];
    if (parent.type != kIOHIDEventTypeDigitizer || !parent.options.collection ||
        bool(parent.options.touch) != bool(active) || bool(parent.options.range) != bool(active))
        return false;
    unsigned index = 0;
    unsigned combined = 0;
    for (unsigned i = 0; i < SAGIT_HID_MAX_CONTACTS; ++i) {
        unsigned bit = 1u << i;
        if (!(present & bit))
            continue;
        auto &finger = events[++index];
        bool down = (active & bit) != 0;
        const uint8_t *p = report + 1 + i * SAGIT_HID_DIGITIZER_CONTACT_BYTES;
        IOFixed x = down ? expectedAxis(p + 2) : state.x[i];
        IOFixed y = down ? expectedAxis(p + 4) : state.y[i];
        unsigned mask = 0;
        if ((state.mask ^ active) & bit)
            mask = kIOHIDDigitizerEventTouch | kIOHIDDigitizerEventRange;
        if (down && (state.x[i] != x || state.y[i] != y)) {
            mask |= kIOHIDDigitizerEventPosition;
            changed |= bit;
        }
        if (finger.type != kIOHIDEventTypeDigitizer || finger.size != sizeof(finger) ||
            finger.transducerIndex != i || finger.transducerType != kIOHIDDigitizerTransducerTypeFinger ||
            finger.options.collection || !finger.options.displayIntegrated ||
            bool(finger.options.range) != down || bool(finger.options.touch) != down ||
            finger.position.x != x || finger.position.y != y || finger.eventMask != mask)
            return false;
        state.x[i] = x;
        state.y[i] = y;
        combined |= mask;
    }
    return parent.eventMask == combined;
}

bool sagit_touch_observe(AbsoluteTime timestamp, const uint8_t (&report)[SAGIT_HID_DIGITIZER_REPORT_BYTES])
{
    auto &state = observation;
    if (!state.client || state.failed)
        return false;
    unsigned active = 0, changed = 0;
    for (unsigned i = 0; i < SAGIT_HID_MAX_CONTACTS; ++i) {
        if (report[1 + i * SAGIT_HID_DIGITIZER_CONTACT_BYTES] & 1)
            active |= 1u << i;
    }
    bool verified = verifyQueue(state, timestamp, report, active, changed);
    if (verified && state.payload) {
        uint8_t hash[32];
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        SHA256_Update(&ctx, state.payload->getBytesNoCopy(), state.payload->getLength());
        SHA256_Final(hash, &ctx);
        printf("sagit_event: frame=%u recv=%u active=%x lift=%x pos=%x bytes=%u sha=%02x%02x%02x%02x\n",
               state.frames + 1, state.callbacks, active, state.mask & ~active, changed,
               state.payload->getLength(), hash[0], hash[1], hash[2], hash[3]);
        state.timestamp = timestamp;
    }
    OSSafeReleaseNULL(state.payload);
    if (!verified) {
        state.failed = true;
        printf("sagit_event: mismatch frame=%u callbacks=%u\n", state.frames + 1, state.callbacks);
        return false;
    }
    ++state.frames;
    state.mask = active;
    return true;
}
