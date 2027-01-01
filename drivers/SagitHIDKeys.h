// Compatibility definitions absent from the public 1915.140.3 headers.
// 20H392 IOHIDDevice::start 0x571b28c..b2bc and valueElement 0x5726cf0..6d24.
// Device and Interface init at 0x5720d90 and 0x572c4b8 intern the same two keys.
#define kHIDPage_AppleVendor 0xff00
#define kHIDUsage_AppleVendor_MultipleInterfaces 0x1a
#define kHIDUsage_AppleVendor_Message 0x23
#define kHIDUsage_AppleVendor_Payload 0x25
#define kIOHIDMultipleInterfaceEnabledKey "MultipleInterfaceEnabled"
#define kIOHIDRequiresTCCAuthorizationKey "RequiresTCCAuthorization"
#define kIOHIDRegisterServiceKey "RegisterService"
#define kIOHIDProtectedAccessKey "ProtectedAccess"
#define kIOHIDDeviceForceInterfaceRematchKey "IOHIDDeviceForceInterfaceRematch"
#define kIOHIDDKStartKey "HIDDKStart"
#define kIOHIDDeviceMessagePropertyUpdateKeys \
    OSSymbol::withCStringNoCopy("DeviceOpenedByEventSystem"), \
    OSSymbol::withCStringNoCopy("TimeSyncEnabled")
#define kIOHIDPropagatePropertyKeys kIOHIDDeviceMessagePropertyUpdateKeys
// IOHIDLibUserClient::processElement tests option bits 16 then 17 at
// 0x571a3a8 and 0x571a3b4. See the pinned IOHIDFamily cstring section.
#define kIOHIDDevicePrivilegedKey "Privileged"
#define kIOHIDExtendedDataKey "ExtendedData"
#define kIOHIDDeviceGameControllerSupportKey "GameControllerSupportedHIDDevice"
#define kIOHIDOptionsPrivateTypeNoDroppedReports (1U << 16)
#define kIOHIDOptionsPrivateTypeIgnoreTaskSuspend (1U << 17)
