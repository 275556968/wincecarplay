#ifndef USB685_INSTALL_H
#define USB685_INSTALL_H

/* WinCE USB client registration exports for CEProbe 6.85.
   The old temporary driver exported only USBDeviceAttach.  Windows CE's
   "Enter a driver name" path calls USBInstallDriver/USBUnInstallDriver, so
   those exports are required for a proper driver installation.  The driver
   remains a whole-device Apple (05AC:12A8) client; extra interfaces are
   claimed in USBDeviceAttach so the composite iPhone does not fall back to
   the unknown-device prompt. */

typedef struct {
    U count, vendor, product, release;
    U deviceClass, deviceSubClass, deviceProtocol;
    U interfaceClass, interfaceSubClass, interfaceProtocol;
} Usb685Settings;

typedef U (*Usb685LoadLibrary)(const C *);
typedef void *(*Usb685GetProcAddress)(U, const C *);
typedef U (*Usb685FreeLibrary)(U);
typedef U (*Usb685RegisterClientID)(const C *);
typedef U (*Usb685RegisterClientSettings)(const C *, const C *, const C *, const void *);
typedef U (*Usb685UnregisterClientSettings)(const C *, const C *, const void *);
typedef U (*Usb685UnregisterClientID)(const C *);

#ifdef NEXT688
#define CEPROBE_USB_ID L"CEProbeIP688"
#elif defined(NEXT687)
#define CEPROBE_USB_ID L"CEProbeIP687"
#elif defined(NEXT686)
#define CEPROBE_USB_ID L"CEProbeIP686"
#else
#define CEPROBE_USB_ID L"CEProbeIP685"
#endif

extern U LoadLibraryW(const C *);
extern void *GetProcAddressW(U, const C *);
extern U FreeLibrary(U);

static void usb685_settings(Usb685Settings *s) {
    s->count = (U)sizeof(*s);
    s->vendor = s->product = s->release = 0;
    s->deviceClass = s->deviceSubClass = s->deviceProtocol = 0;
    s->interfaceClass = s->interfaceSubClass = s->interfaceProtocol = 0;
    s->vendor = 0x05acu;
    s->product = 0x12a8u;
    s->release = 0xffffffffu;
    s->deviceClass = s->deviceSubClass = s->deviceProtocol = 0xffffffffu;
    s->interfaceClass = s->interfaceSubClass = s->interfaceProtocol = 0xffffffffu;
}

static int usb685_apple_device(U handle, const UsbFns *api) {
    const Device *d;
    if (!handle || !api || !api->info) return 0;
    d = api->info(handle);
    if (!d || d->bytes != sizeof(Device) || d->desc[0] != 18 || d->desc[1] != 1) return 0;
    return ((U)d->desc[8] | ((U)d->desc[9] << 8)) == PHONE_VID &&
           ((U)d->desc[10] | ((U)d->desc[11] << 8)) == PHONE_PID;
}

U USBInstallDriver(const C *driverPath) {
    U lib;
    Usb685RegisterClientID regId;
    Usb685RegisterClientSettings regSettings;
    Usb685Settings settings;
    U ok = 0;
    if (!driverPath || !driverPath[0]) return 0;
    lib = LoadLibraryW(L"usbd.dll");
    if (!lib) return 0;
    regId = (Usb685RegisterClientID)GetProcAddressW(lib, L"RegisterClientDriverID");
    regSettings = (Usb685RegisterClientSettings)GetProcAddressW(lib, L"RegisterClientSettings");
    if (regId && regSettings) {
        usb685_settings(&settings);
        if (regId(CEPROBE_USB_ID)) ok = regSettings(driverPath, CEPROBE_USB_ID, 0, &settings);
    }
    FreeLibrary(lib);
    return ok;
}

U USBUnInstallDriver(void) {
    U lib;
    Usb685UnregisterClientSettings unregSettings;
    Usb685UnregisterClientID unregId;
    Usb685Settings settings;
    U ok = 0;
    lib = LoadLibraryW(L"usbd.dll");
    if (!lib) return 0;
    unregSettings = (Usb685UnregisterClientSettings)GetProcAddressW(lib, L"UnRegisterClientSettings");
    unregId = (Usb685UnregisterClientID)GetProcAddressW(lib, L"UnRegisterClientDriverID");
    if (unregSettings) {
        usb685_settings(&settings);
        ok = unregSettings(CEPROBE_USB_ID, 0, &settings);
    }
    if (unregId) unregId(CEPROBE_USB_ID);
    FreeLibrary(lib);
    return ok;
}
#endif
