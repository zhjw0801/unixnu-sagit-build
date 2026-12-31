#pragma once

#include "SagitTouchEventService.h"

// One receiver lives for the lifetime of the polling session.
extern "C" bool sagit_touch_observer_open(SagitTouchEventService *service);
extern "C" void sagit_touch_observer_close();
bool sagit_touch_observe(AbsoluteTime timestamp, const uint8_t (&report)[SAGIT_HID_DIGITIZER_REPORT_BYTES]);
