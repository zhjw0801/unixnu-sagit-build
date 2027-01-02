#pragma once

#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOWorkLoop.h>

class SagitButtonsDevice final : public IOHIDDevice {
    OSDeclareDefaultStructors(SagitButtonsDevice)

public:
    using IOHIDDevice::getReport;
    using IOHIDDevice::setReport;

    bool prepareInput();
    IOWorkLoop *getWorkLoop() const override { return inputLoop; }
    bool handleStart(IOService *provider) override;
    void handleStop(IOService *provider) override;
    void free() override;
    OSString *newTransportString() const override;
    OSString *newProductString() const override;
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override;
    IOReturn getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) override;
    IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits) override;

private:
    IOWorkLoop *inputLoop = nullptr;
};
