#include "SagitButtonEventService.h"
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/hid/IOHIDInterface.h>

OSDefineMetaClassAndStructors(SagitButtonEventService, IOHIDEventService)

namespace {
constexpr uint16_t consumerPage = 0x0c;
constexpr uint16_t consumerControl = 0x01;

constexpr struct {
    uint8_t bit;
    uint16_t usage;
} buttonUsages[] = {
    {SAGIT_BUTTONS_POWER, 0x30},
    {SAGIT_BUTTONS_VOL_UP, 0xe9},
    {SAGIT_BUTTONS_VOL_DOWN, 0xea},
    {SAGIT_BUTTONS_HOME, 0x40},
};
}

bool SagitButtonEventService::handleStart(IOService *provider)
{
    auto *interface = OSDynamicCast(IOHIDInterface, provider);
    if (!interface || !IOHIDEventService::handleStart(provider))
        return false;
    elements = interface->createMatchingElements();
    if (!elements)
        return false;
    for (unsigned i = 0; i < elements->getCount(); ++i) {
        auto *element = OSDynamicCast(IOHIDElement, elements->getObject(i));
        if (element && element->getType() == kIOHIDElementTypeCollection &&
            element->getUsagePage() == consumerPage && element->getUsage() == consumerControl) {
            sagit_buttons_init(&buttons, nullptr);
            published = 0;
            // Publish these matching properties in the service's registry dictionary.
            return setProperty("HIDDefaultBehavior", kOSBooleanTrue) &&
                setProperty("PrimaryUsagePage", consumerPage, 32) &&
                setProperty("PrimaryUsage", consumerControl, 32);
        }
    }
    return false;
}

void SagitButtonEventService::free()
{
    OSSafeReleaseNULL(elements);
    IOHIDEventService::free();
}

bool SagitButtonEventService::update(AbsoluteTime timestamp, uint8_t ponStatus,
                                    uint8_t gpio6Status, uint8_t homeHint, uint64_t nowMs)
{
    return publish(timestamp, sagit_buttons_update(&buttons, ponStatus, gpio6Status, homeHint, nowMs));
}

bool SagitButtonEventService::forceRelease(AbsoluteTime timestamp)
{
    return publish(timestamp, sagit_buttons_force_release(&buttons));
}

bool SagitButtonEventService::publish(AbsoluteTime timestamp, uint8_t report)
{
    for (const auto &button : buttonUsages) {
        if (!((published ^ report) & button.bit))
            continue;
        const bool down = (report & button.bit) != 0;
        auto *event = IOHIDEvent::keyboardEvent(timestamp, consumerPage, button.usage, down);
        if (!event)
            continue;
        dispatchEvent(event);
        event->release();
        published ^= button.bit;
    }
    return published == report;
}
