// A single-provider adapter for the fixed Sagit 10-slot report. The existing
// IOHIDInterface action runs synchronously on SagitDigitizer's work loop.
#pragma once

#include <IOKit/hid/IOHIDEventService.h>
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/hid/IOHIDInterface.h>

extern "C" {
#include "sagit_hid_publication.h"
}

class SagitTouchEventService final : public IOHIDEventService {
    OSDeclareDefaultStructors(SagitTouchEventService)

public:
    bool handleStart(IOService *provider) override;
    OSArray *getReportElements() override { return elements; }
    void free() override;
    bool submit(AbsoluteTime timestamp, const uint8_t (&bytes)[SAGIT_HID_DIGITIZER_REPORT_BYTES]);

private:
    struct Contact {
        IOFixed x;
        IOFixed y;
        bool down;
    };
    OSArray *elements = nullptr;
    Contact previous[SAGIT_HID_MAX_CONTACTS] = {};
    IOFixed centroidX = 0;
    IOFixed centroidY = 0;
};

// The poll thread owns the session. Its consumer closes before digitizer_end.
SagitTouchEventService *sagit_digitizer_event_service();
