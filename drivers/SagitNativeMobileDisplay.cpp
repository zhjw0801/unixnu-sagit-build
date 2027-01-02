// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "OriginalMobileFramebufferABI_20H392.h"

#include <IOKit/IOLib.h>
#include <IOKit/IOUserClient.h>
#include <pexpert/pexpert.h>
#include <libkern/c++/OSSymbol.h>

class SagitNativeMobileDisplay : public IOMobileFramebuffer {
    OSDeclareDefaultStructors(SagitNativeMobileDisplay)

    uint32_t width_ = 0;
    uint32_t height_ = 0;

public:
    bool initWithDimensions(uint32_t width, uint32_t height)
    {
        if (!IOService::init(nullptr) || width == 0 || height == 0 ||
            width > 16384 || height > 16384) {
            return false;
        }

        width_ = width;
        height_ = height;
        return true;
    }

    bool init(OSDictionary *properties = nullptr) override
    {
        if (!IOService::init(properties)) {
            return false;
        }

        PE_Video console = {};
        if (PE_current_console(&console) != 0 || console.v_baseAddr == 0 ||
            console.v_width == 0 || console.v_height == 0 ||
            console.v_width > UINT32_MAX || console.v_height > UINT32_MAX ||
            console.v_depth != 32 || console.v_rotate != 0 ||
            console.v_rowBytes < console.v_width * 4 ||
            console.v_rowBytes > UINT64_MAX / console.v_height) {
            return false;
        }

        width_ = static_cast<uint32_t>(console.v_width);
        height_ = static_cast<uint32_t>(console.v_height);
        return true;
    }

    IOReturn beforeExternalMethod() override
    {
        return width_ && height_ ? kIOReturnSuccess : kIOReturnNotReady;
    }

    IOReturn releaseClientState(IOUserClient *client) override
    {
        // This prototype allocates no per-client state.
        return client && client->getProvider() == this ? kIOReturnSuccess : kIOReturnBadArgument;
    }

    void getDisplayDimensions(uint32_t *width, uint32_t *height) override
    {
        if (!width || !height) {
            panic("SagitNativeMobileDisplay: invalid dimensions output pointers");
        }
        *width = width_;
        *height = height_;
    }

#define SAGIT_UNCLASSIFIED_SLOT(slot)                                 \
    __attribute__((noreturn)) void unclassified##slot() override      \
    {                                                                \
        panic("SagitNativeMobileDisplay: unclassified slot %u", slot##U); \
    }

    SAGIT_UNCLASSIFIED_SLOT(168)
    SAGIT_UNCLASSIFIED_SLOT(169)
    SAGIT_UNCLASSIFIED_SLOT(170)
    SAGIT_UNCLASSIFIED_SLOT(171)
    SAGIT_UNCLASSIFIED_SLOT(172)
    SAGIT_UNCLASSIFIED_SLOT(173)
    SAGIT_UNCLASSIFIED_SLOT(174)
    SAGIT_UNCLASSIFIED_SLOT(175)
    SAGIT_UNCLASSIFIED_SLOT(176)
    SAGIT_UNCLASSIFIED_SLOT(177)
    SAGIT_UNCLASSIFIED_SLOT(178)
    SAGIT_UNCLASSIFIED_SLOT(179)
    SAGIT_UNCLASSIFIED_SLOT(180)
    SAGIT_UNCLASSIFIED_SLOT(181)
    SAGIT_UNCLASSIFIED_SLOT(183)
    SAGIT_UNCLASSIFIED_SLOT(184)
    SAGIT_UNCLASSIFIED_SLOT(185)
    SAGIT_UNCLASSIFIED_SLOT(186)
    SAGIT_UNCLASSIFIED_SLOT(187)
    SAGIT_UNCLASSIFIED_SLOT(188)
    SAGIT_UNCLASSIFIED_SLOT(189)
    SAGIT_UNCLASSIFIED_SLOT(190)
    SAGIT_UNCLASSIFIED_SLOT(191)
    SAGIT_UNCLASSIFIED_SLOT(192)
    SAGIT_UNCLASSIFIED_SLOT(194)
    SAGIT_UNCLASSIFIED_SLOT(195)
    SAGIT_UNCLASSIFIED_SLOT(196)
    SAGIT_UNCLASSIFIED_SLOT(197)
    SAGIT_UNCLASSIFIED_SLOT(198)
    SAGIT_UNCLASSIFIED_SLOT(199)
    SAGIT_UNCLASSIFIED_SLOT(200)
    SAGIT_UNCLASSIFIED_SLOT(201)
    SAGIT_UNCLASSIFIED_SLOT(202)
    SAGIT_UNCLASSIFIED_SLOT(203)
    SAGIT_UNCLASSIFIED_SLOT(204)
    SAGIT_UNCLASSIFIED_SLOT(205)
    SAGIT_UNCLASSIFIED_SLOT(206)
    SAGIT_UNCLASSIFIED_SLOT(207)
    SAGIT_UNCLASSIFIED_SLOT(208)
    SAGIT_UNCLASSIFIED_SLOT(209)
    SAGIT_UNCLASSIFIED_SLOT(210)
    SAGIT_UNCLASSIFIED_SLOT(211)
    SAGIT_UNCLASSIFIED_SLOT(212)
    SAGIT_UNCLASSIFIED_SLOT(213)
    SAGIT_UNCLASSIFIED_SLOT(214)
    SAGIT_UNCLASSIFIED_SLOT(215)
    SAGIT_UNCLASSIFIED_SLOT(216)
    SAGIT_UNCLASSIFIED_SLOT(217)
    SAGIT_UNCLASSIFIED_SLOT(218)
    SAGIT_UNCLASSIFIED_SLOT(219)
    SAGIT_UNCLASSIFIED_SLOT(220)
    SAGIT_UNCLASSIFIED_SLOT(221)
    SAGIT_UNCLASSIFIED_SLOT(222)
    SAGIT_UNCLASSIFIED_SLOT(223)
    SAGIT_UNCLASSIFIED_SLOT(224)
    SAGIT_UNCLASSIFIED_SLOT(225)
    SAGIT_UNCLASSIFIED_SLOT(226)
    SAGIT_UNCLASSIFIED_SLOT(227)
    SAGIT_UNCLASSIFIED_SLOT(228)
    SAGIT_UNCLASSIFIED_SLOT(229)
    SAGIT_UNCLASSIFIED_SLOT(230)
    SAGIT_UNCLASSIFIED_SLOT(231)
    SAGIT_UNCLASSIFIED_SLOT(232)
    SAGIT_UNCLASSIFIED_SLOT(233)
    SAGIT_UNCLASSIFIED_SLOT(234)
    SAGIT_UNCLASSIFIED_SLOT(235)
    SAGIT_UNCLASSIFIED_SLOT(236)
    SAGIT_UNCLASSIFIED_SLOT(237)
    SAGIT_UNCLASSIFIED_SLOT(238)
    SAGIT_UNCLASSIFIED_SLOT(239)
    SAGIT_UNCLASSIFIED_SLOT(240)
    SAGIT_UNCLASSIFIED_SLOT(241)
    SAGIT_UNCLASSIFIED_SLOT(242)
    SAGIT_UNCLASSIFIED_SLOT(243)
    SAGIT_UNCLASSIFIED_SLOT(244)
    SAGIT_UNCLASSIFIED_SLOT(245)
    SAGIT_UNCLASSIFIED_SLOT(247)
    SAGIT_UNCLASSIFIED_SLOT(248)
    SAGIT_UNCLASSIFIED_SLOT(249)
    SAGIT_UNCLASSIFIED_SLOT(250)
    SAGIT_UNCLASSIFIED_SLOT(251)
#undef SAGIT_UNCLASSIFIED_SLOT
};

static_assert(sizeof(SagitNativeMobileDisplay) == 152);

OSDefineMetaClassAndStructors(SagitNativeMobileDisplay, IOMobileFramebuffer)

static bool mobileDisplayMetaClassRegistered()
{
    // C++ module initialization must register the metaclass before allocation.
    const OSSymbol *name = OSSymbol::withCString("SagitNativeMobileDisplay");
    if (!name) {
        return false;
    }
    const OSMetaClass *meta = OSMetaClass::getMetaClassWithName(name);
    name->release();
    return meta == &SagitNativeMobileDisplay::gMetaClass;
}

extern "C" IOService *sagit_native_mobile_display_create(void);
extern "C" IOService *sagit_native_mobile_display_create_for_dimensions(uint32_t, uint32_t);

extern "C" IOService *sagit_native_mobile_display_create(void)
{
    if (!mobileDisplayMetaClassRegistered()) {
        return nullptr;
    }

    auto *display = new SagitNativeMobileDisplay;
    if (display && !display->init()) {
        display->release();
        return nullptr;
    }
    return display;
}

extern "C" IOService *sagit_native_mobile_display_create_for_dimensions(uint32_t width, uint32_t height)
{
    if (!mobileDisplayMetaClassRegistered()) {
        return nullptr;
    }

    auto *display = new SagitNativeMobileDisplay;
    if (display && !display->initWithDimensions(width, height)) {
        display->release();
        return nullptr;
    }
    return display;
}
