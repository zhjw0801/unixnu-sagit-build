/*
 * S3330 digitizer for the pinned, source-built IOHIDFamily device stack.
 */
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#ifdef SAGIT_SOURCE_IOHID
#include <IOKit/hid/IOHIDInterface.h>
#include <IOKit/IOLib.h>
#include <libkern/libkern.h>
#ifdef SAGIT_SOURCE_EVENTS
#include "SagitTouchObserver.h"
#endif
static_assert(sizeof(IOHIDDevice) == 0xd0, "20H392 IOHIDDevice layout");
static_assert(sizeof(IOHIDInterface) == 0x108, "20H392 IOHIDInterface layout");
#endif

extern "C" {
#include "sagit_hid_publication.h"
#ifdef SAGIT_SOURCE_IOHID
bool sagit_digitizer_ready(void);
#endif
}

class SagitDigitizer final : public IOHIDDevice {
    OSDeclareDefaultStructors(SagitDigitizer)

public:
    using IOHIDDevice::getReport;
    using IOHIDDevice::setReport;

#ifdef SAGIT_SOURCE_IOHID
    bool prepareInput();
    IOWorkLoop *getWorkLoop() const override { return inputLoop; }
#endif
    bool handleStart(IOService *provider) override;
    void handleStop(IOService *provider) override;
    void free() override;
    OSString *newTransportString() const override;
    OSString *newProductString() const override;
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override;
    IOReturn getReport(IOMemoryDescriptor *out, IOHIDReportType type,
                       IOOptionBits options) override;
    IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) override;

    // The polling thread holds a device reference through each synchronous call.
    static int consume(const uint8_t *bytes, size_t length, void *context);

private:
    static IOReturn gatedReport(OSObject *owner, void *data, void *, void *, void *);
    IOWorkLoop *inputLoop = nullptr;
    IOBufferMemoryDescriptor *inputBuffer = nullptr;
    bool accepting = false;
    bool sending = false;
};

OSDefineMetaClassAndStructors(SagitDigitizer, IOHIDDevice)

#ifdef SAGIT_SOURCE_IOHID
bool
SagitDigitizer::prepareInput()
{
    // IOHIDDevice::start queries this before it invokes handleStart.
    inputLoop = IOWorkLoop::workLoop();
    return inputLoop && setProperty("Built-In", true) &&
        setProperty("DisplayIntegrated", true) &&
        setProperty("DigitizerCollectionDispatch", true) &&
        setProperty("HIDDefaultBehavior", true);
}
#endif

bool
SagitDigitizer::handleStart(IOService *provider)
{
    if (!IOHIDDevice::handleStart(provider) || inputBuffer) {
        return false;
    }
#ifndef SAGIT_SOURCE_IOHID
    inputLoop = getWorkLoop();
    if (!inputLoop) {
        return false;
    }
    inputLoop->retain();
#endif
    inputBuffer = IOBufferMemoryDescriptor::withCapacity(
        SAGIT_HID_DIGITIZER_REPORT_BYTES, kIODirectionInOut);
    accepting = inputBuffer != nullptr;
    return accepting;
}

void
SagitDigitizer::handleStop(IOService *provider)
{
    if (inputLoop) {
        inputLoop->runAction(gatedReport, this);
    }
    IOHIDDevice::handleStop(provider);
}

void
SagitDigitizer::free()
{
    OSSafeReleaseNULL(inputBuffer);
    OSSafeReleaseNULL(inputLoop);
    IOHIDDevice::free();
}

OSString *
SagitDigitizer::newTransportString() const
{
    return OSString::withCString("I2C");
}

OSString *
SagitDigitizer::newProductString() const
{
    return OSString::withCString("Mi 6 Synaptics S3330");
}

IOReturn
SagitDigitizer::newReportDescriptor(IOMemoryDescriptor **out) const
{
    if (!out) {
        return kIOReturnBadArgument;
    }
    *out = nullptr;
    uint8_t descriptor[SAGIT_HID_DESCRIPTOR_BYTES];
    if (sagit_hid_build_descriptor(descriptor, sizeof(descriptor)) != sizeof(descriptor)) {
        return kIOReturnError;
    }
    *out = IOBufferMemoryDescriptor::withBytes(descriptor, sizeof(descriptor), kIODirectionNone);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn
SagitDigitizer::getReport(IOMemoryDescriptor *out, IOHIDReportType type, IOOptionBits options)
{
    if (type != kIOHIDReportTypeFeature || (options & 0xffU) != SAGIT_HID_DIGITIZER_FEATURE_ID) {
        return kIOReturnUnsupported;
    }
    const uint8_t maximum[] = { SAGIT_HID_DIGITIZER_FEATURE_ID, SAGIT_HID_MAX_CONTACTS };
    if (!out || out->getLength() < sizeof(maximum)) {
        return kIOReturnBadArgument;
    }
    return out->writeBytes(0, maximum, sizeof(maximum)) == sizeof(maximum)
        ? kIOReturnSuccess : kIOReturnIOError;
}

IOReturn
SagitDigitizer::setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits)
{
    return kIOReturnUnsupported;
}

IOReturn
SagitDigitizer::gatedReport(OSObject *owner, void *data, void *, void *, void *)
{
    auto *device = static_cast<SagitDigitizer *>(owner);
    if (!data) {
        device->accepting = false;
        return kIOReturnSuccess;
    }
    if (!device->accepting || device->isInactive()) {
        return kIOReturnOffline;
    }
    // IOWorkLoop gates are recursive. Keep the in-flight packet immutable.
    if (device->sending) {
        return kIOReturnBusy;
    }
    const size_t length = SAGIT_HID_DIGITIZER_REPORT_BYTES;
    if (device->inputBuffer->writeBytes(0, data, length) != length) {
        return kIOReturnIOError;
    }
    device->sending = true;
    IOReturn rc = device->handleReport(device->inputBuffer, kIOHIDReportTypeInput, 0);
    device->sending = false;
    return rc;
}

int
SagitDigitizer::consume(const uint8_t *bytes, size_t length, void *context)
{
    if (!bytes || length != SAGIT_HID_DIGITIZER_REPORT_BYTES ||
        bytes[0] != SAGIT_HID_DIGITIZER_REPORT_ID || !context) {
        return SAGIT_HID_ERR_INVALID;
    }
    auto *device = static_cast<SagitDigitizer *>(context);
#ifdef SAGIT_SOURCE_IOHID
    const bool ready = sagit_digitizer_ready();
#else
    const bool ready = sagit_hid_native_abi_qualified();
#endif
    if (!device->inputLoop || !ready) {
        return SAGIT_HID_ERR_NO_SINK;
    }
    IOReturn result = device->inputLoop->runAction(gatedReport, device,
        const_cast<uint8_t *>(bytes));
    return result == kIOReturnSuccess ? SAGIT_HID_OK : SAGIT_HID_ERR_NO_SINK;
}

#ifdef SAGIT_SOURCE_IOHID
// A single kernel client receives the interrupt report from IOHIDInterface.
// The poll thread owns the client and device until the final neutral report.
#ifdef SAGIT_SOURCE_EVENTS
using SagitInterfaceClient = SagitTouchEventService;
#else
using SagitInterfaceClient = IOService;
#endif

struct SagitInputSession {
    SagitDigitizer *device;
    IOHIDInterface *interface;
    SagitInterfaceClient *client;
    unsigned received;
    unsigned previous;
    uint8_t report[SAGIT_HID_DIGITIZER_REPORT_BYTES];
};

static SagitInputSession session;

#ifdef SAGIT_SOURCE_EVENTS
SagitTouchEventService *sagit_digitizer_event_service()
{
    return session.client;
}
#endif

extern "C" bool
sagit_digitizer_ready(void)
{
    return session.client && !session.client->isInactive() &&
        !session.interface->isInactive() && !session.device->isInactive();
}

static void
receiveReport(OSObject *target, AbsoluteTime timestamp, IOMemoryDescriptor *report,
              IOHIDReportType type, UInt32 reportID, void *context)
{
    auto *s = static_cast<SagitInputSession *>(context);
    if (target != s->client || !timestamp || !report || type != kIOHIDReportTypeInput ||
        reportID != SAGIT_HID_DIGITIZER_REPORT_ID || report->getLength() != sizeof(s->report) ||
        report->readBytes(0, s->report, sizeof(s->report)) != sizeof(s->report)) {
        return;
    }
#ifdef SAGIT_SOURCE_EVENTS
    if (!s->client->submit(timestamp, s->report) || !sagit_touch_observe(timestamp, s->report)) {
        return;
    }
#endif
    ++s->received;
}

static IOHIDInterface *
copyInterface(SagitDigitizer *device)
{
    // IOHIDDevice creates its nubs in its asynchronous first-match callback.
    for (unsigned attempt = 0; attempt < 150; ++attempt) {
        OSIterator *clients = device->getClientIterator();
        if (clients) {
            while (OSObject *object = clients->getNextObject()) {
                auto *nub = OSDynamicCast(IOHIDInterface, object);
                if (nub && nub->getProvider() == device &&
                    (nub->getState() & kIOServiceRegisteredState) && !nub->isInactive()) {
                    nub->retain();
                    clients->release();
                    return nub;
                }
            }
            clients->release();
        }
        IOSleep(10);
    }
    return nullptr;
}

extern "C" void
sagit_digitizer_end(void)
{
    if (session.client) {
        session.interface->close(session.client);
#ifdef SAGIT_SOURCE_EVENTS
        sagit_touch_observer_close();
        session.client->terminate(kIOServiceSynchronous);
#else
        session.client->stop(session.interface);
        session.client->detach(session.interface);
#endif
        OSSafeReleaseNULL(session.client);
    }
    OSSafeReleaseNULL(session.interface);
    if (session.device) {
        session.device->terminate();
        OSSafeReleaseNULL(session.device);
    }
}

static bool
openClient(IOHIDInterface *nub)
{
    auto *client = new SagitInterfaceClient;
    if (!client) {
        return false;
    }
    if (!client->init() || !client->attach(nub)) {
        client->release();
        return false;
    }
    bool started = client->start(nub);
    if (started && nub->open(client, 0, receiveReport, &session)) {
        session.client = client;
#ifdef SAGIT_SOURCE_EVENTS
        if (!sagit_touch_observer_open(client)) {
            return false;
        }
#endif
        return true;
    }
#ifdef SAGIT_SOURCE_EVENTS
    if (started) {
        client->terminate(kIOServiceSynchronous);
        client->release();
        return false;
    }
#else
    if (started) {
        client->stop(nub);
    }
#endif
    client->detach(nub);
    client->release();
    return false;
}

extern "C" int
sagit_digitizer_begin(void)
{
    if (session.device) {
        return SAGIT_HID_ERR_INVALID;
    }
    IOService *provider = IOService::getResourceService();
    auto *device = provider ? new SagitDigitizer : nullptr;
    if (!device || !device->init() || !device->prepareInput() || !device->attach(provider)) {
        OSSafeReleaseNULL(device);
        printf("sagit_iohid: IOResources attach failed\n");
        return SAGIT_HID_ERR_NO_SINK;
    }
    // start() registers the service on success and invokes stop() on failure.
    if (!device->start(provider)) {
        device->detach(provider);
        device->release();
        printf("sagit_iohid: IOHIDDevice start failed\n");
        return SAGIT_HID_ERR_NO_SINK;
    }
    session.device = device;
    session.received = session.previous = 0;
    session.interface = copyInterface(device);
    if (!session.interface || !openClient(session.interface)) {
        printf("sagit_iohid: interface=%u client open failed\n", session.interface ? 1U : 0U);
        sagit_digitizer_end();
        return SAGIT_HID_ERR_NO_SINK;
    }
    printf("sagit_iohid: IOHIDFamily attach source=1915.140.3 device=%llx interface=%llx "
           "provider=%llx client=%llx\n", device->getRegistryEntryID(),
           session.interface->getRegistryEntryID(), session.interface->getProvider()->getRegistryEntryID(),
           session.client->getRegistryEntryID());
    return SAGIT_HID_OK;
}

extern "C" int
sagit_digitizer_submit(const uint8_t *bytes, size_t length, void *)
{
    if (!session.client || length != sizeof(session.report)) {
        return SAGIT_HID_ERR_NO_SINK;
    }
    unsigned before = session.received;
    int rc = SagitDigitizer::consume(bytes, length, session.device);
    if (rc != SAGIT_HID_OK || session.received != before + 1 ||
        memcmp(session.report, bytes, length) != 0) {
        printf("sagit_iohid: delivery failed rc=%d callbacks=%u\n", rc, session.received - before);
        return SAGIT_HID_ERR_NO_SINK;
    }
    unsigned count = session.report[length - 3];
    const char *event = count ? (session.previous ? "move" : "down")
                              : (session.previous ? "up" : "neutral");
    if (session.received <= 3 || count || session.previous || !(session.received % 50)) {
        printf("sagit_iohid: callback=%u event=%s contacts=%u scan=%u len=%zu\n",
               session.received, event, count,
               session.report[length - 2] | (session.report[length - 1] << 8), length);
    }
    session.previous = count;
    return SAGIT_HID_OK;
}
#endif
