/*
 * Source-built S3330 digitizer. Only the source-interface build compiles this
 * class while 20H392 IOHIDFamily linkage remains unqualified.
 */
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOBufferMemoryDescriptor.h>

extern "C" {
#include "sagit_hid_publication.h"
}

class SagitDigitizer final : public IOHIDDevice {
    OSDeclareDefaultStructors(SagitDigitizer)

public:
    using IOHIDDevice::getReport;
    using IOHIDDevice::setReport;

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

bool
SagitDigitizer::handleStart(IOService *provider)
{
    if (!IOHIDDevice::handleStart(provider) || inputLoop) {
        return false;
    }
    inputLoop = getWorkLoop();
    if (!inputLoop) {
        return false;
    }
    inputLoop->retain();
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
    if (!device->inputLoop || !sagit_hid_native_abi_qualified()) {
        return SAGIT_HID_ERR_NO_SINK;
    }
    IOReturn result = device->inputLoop->runAction(gatedReport, device,
        const_cast<uint8_t *>(bytes));
    return result == kIOReturnSuccess ? SAGIT_HID_OK : SAGIT_HID_ERR_NO_SINK;
}
