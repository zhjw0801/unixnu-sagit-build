#include "SagitTouchEventService.h"
#include <IOKit/hid/IOHIDUsageTables.h>

OSDefineMetaClassAndStructors(SagitTouchEventService, IOHIDEventService)

bool SagitTouchEventService::handleStart(IOService *provider)
{
    auto *interface = OSDynamicCast(IOHIDInterface, provider);
    if (!interface || !IOHIDEventService::handleStart(provider))
        return false;
    // IOHIDDevice publishes this opt-in on its interface. HID family
    // matching looks it up directly on the registered event service.
    if (interface->getProperty("HIDDefaultBehavior") == kOSBooleanTrue &&
        !setProperty("HIDDefaultBehavior", kOSBooleanTrue))
        return false;
    elements = interface->createMatchingElements();
    if (!elements)
        return false;
    for (unsigned i = 0; i < elements->getCount(); ++i) {
        auto *element = OSDynamicCast(IOHIDElement, elements->getObject(i));
        if (element && element->getType() == kIOHIDElementTypeCollection &&
            element->getUsagePage() == kHIDPage_Digitizer &&
            element->getUsage() == kHIDUsage_Dig_TouchScreen)
            return true;
    }
    return false;
}

void SagitTouchEventService::free()
{
    OSSafeReleaseNULL(elements);
    IOHIDEventService::free();
}

static IOFixed coordinate(const uint8_t *data)
{
    unsigned value = data[0] | (unsigned(data[1]) << 8);
    return static_cast<IOFixed>((value << 16) / 32767);
}

bool SagitTouchEventService::submit(AbsoluteTime timestamp,
                                   const uint8_t (&bytes)[SAGIT_HID_DIGITIZER_REPORT_BYTES])
{
    if (bytes[0] != SAGIT_HID_DIGITIZER_REPORT_ID)
        return false;
    Contact current[SAGIT_HID_MAX_CONTACTS] = {};
    unsigned active = 0, children = 0;
    IOFixed totalX = 0, totalY = 0;
    for (unsigned i = 0; i < SAGIT_HID_MAX_CONTACTS; ++i) {
        const uint8_t *slot = bytes + 1 + i * SAGIT_HID_DIGITIZER_CONTACT_BYTES;
        if ((slot[0] != 4 && slot[0] != 7) || slot[1] != i || slot[3] > 127 ||
            slot[5] > 127 || slot[8] != 0)
            return false;
        current[i] = previous[i];
        current[i].down = slot[0] == 7;
        if (current[i].down) {
            current[i].x = coordinate(slot + 2);
            current[i].y = coordinate(slot + 4);
            totalX += current[i].x;
            totalY += current[i].y;
            ++active;
        }
        if (current[i].down || previous[i].down)
            ++children;
    }
    if (active != bytes[sizeof(bytes) - 3])
        return false;
    if (!children)
        return true;

    // Keep the last centroid on release. A finger lift also retains its own
    // last position, independently of any unused coordinates in this report.
    IOFixed x = active ? totalX / static_cast<int>(active) : centroidX;
    IOFixed y = active ? totalY / static_cast<int>(active) : centroidY;
    auto *collection = IOHIDEvent::digitizerEvent(timestamp, 0, kIOHIDDigitizerTransducerTypeFinger,
                                                  active != 0, 0, x, y);
    if (!collection)
        return false;
    unsigned combined = 0;
    for (unsigned i = 0; i < SAGIT_HID_MAX_CONTACTS; ++i) {
        const Contact &before = previous[i];
        const Contact &now = current[i];
        if (!now.down && !before.down)
            continue;
        auto *finger = IOHIDEvent::digitizerEvent(timestamp, i, kIOHIDDigitizerTransducerTypeFinger,
                                                  now.down, 0, now.x, now.y);
        if (!finger) {
            collection->release();
            return false;
        }
        unsigned mask = 0;
        if (before.down != now.down)
            mask |= kIOHIDDigitizerEventTouch | kIOHIDDigitizerEventRange;
        if (now.down && (before.x != now.x || before.y != now.y))
            mask |= kIOHIDDigitizerEventPosition;
        finger->setIntegerValue(kIOHIDEventFieldDigitizerTouch, now.down);
        finger->setIntegerValue(kIOHIDEventFieldDigitizerEventMask, mask);
        finger->setIntegerValue(kIOHIDEventFieldDigitizerIsDisplayIntegrated, 1);
        collection->appendChild(finger);
        finger->release();
        combined |= mask;
    }
    if (!collection->getChildren() || collection->getChildren()->getCount() != children) {
        collection->release();
        return false;
    }
    collection->setIntegerValue(kIOHIDEventFieldDigitizerCollection, 1);
    collection->setIntegerValue(kIOHIDEventFieldDigitizerTouch, active != 0);
    collection->setIntegerValue(kIOHIDEventFieldDigitizerEventMask, combined);
    collection->setIntegerValue(kIOHIDEventFieldDigitizerIsDisplayIntegrated, 1);
    dispatchEvent(collection);
    collection->release();
    memcpy(previous, current, sizeof(previous));
    centroidX = x;
    centroidY = y;
    return true;
}
