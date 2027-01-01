#pragma once

#include <IOKit/hid/IOHIDEventService.h>

#include "SagitButtons.h"

// Client of a dedicated Consumer Control IOHIDInterface. After start, the
// caller serializes updates and releases on its input work loop.
class SagitButtonEventService final : public IOHIDEventService {
    OSDeclareDefaultStructors(SagitButtonEventService)

public:
    bool handleStart(IOService *provider) override;
    OSArray *getReportElements() override { return elements; }
    void free() override;

    // Both methods return false if any event could not be allocated. A later
    // call retries any edge still needed to reach the current report state.
    bool update(AbsoluteTime timestamp, uint8_t ponStatus, uint8_t gpio6Status,
                uint8_t homeHint, uint64_t nowMs);
    // Call before stopping the service or suspending the input source.
    bool forceRelease(AbsoluteTime timestamp);

private:
    bool publish(AbsoluteTime timestamp, uint8_t report);

    OSArray *elements = nullptr;
    SagitButtons buttons = {};
    uint8_t published = 0;
};
