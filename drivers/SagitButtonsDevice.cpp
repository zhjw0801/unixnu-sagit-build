#include "SagitButtonsDevice.h"
#include "SagitButtons.h"
#include <IOKit/IOBufferMemoryDescriptor.h>

#ifdef SAGIT_SOURCE_IOHID
#include <IOKit/hid/IOHIDInterface.h>
static_assert(sizeof(IOHIDDevice) == 0xd0, "20H392 IOHIDDevice layout");
static_assert(sizeof(IOHIDInterface) == 0x108, "20H392 IOHIDInterface layout");
#endif

OSDefineMetaClassAndStructors(SagitButtonsDevice, IOHIDDevice)

bool SagitButtonsDevice::prepareInput()
{
    // IOHIDDevice::start obtains the work loop before calling handleStart.
    inputLoop = IOWorkLoop::workLoop();
    return inputLoop && setProperty("Built-In", true) &&
        setProperty("HIDDefaultBehavior", true);
}

bool SagitButtonsDevice::handleStart(IOService *provider)
{
    return IOHIDDevice::handleStart(provider);
}

void SagitButtonsDevice::handleStop(IOService *provider)
{
    IOHIDDevice::handleStop(provider);
}

void SagitButtonsDevice::free()
{
    OSSafeReleaseNULL(inputLoop);
    IOHIDDevice::free();
}

OSString *SagitButtonsDevice::newTransportString() const
{
    return OSString::withCString("SPMI");
}

OSString *SagitButtonsDevice::newProductString() const
{
    return OSString::withCString("Mi 6 PM8998 Consumer Buttons");
}

IOReturn SagitButtonsDevice::newReportDescriptor(IOMemoryDescriptor **out) const
{
    if (!out)
        return kIOReturnBadArgument;
    size_t size;
    const auto *descriptor = sagit_buttons_descriptor(&size);
    *out = IOBufferMemoryDescriptor::withBytes(descriptor, size, kIODirectionNone);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn SagitButtonsDevice::getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits)
{
    return kIOReturnUnsupported;
}

IOReturn SagitButtonsDevice::setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits)
{
    return kIOReturnUnsupported;
}
