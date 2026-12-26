#pragma once
#include <stddef.h>
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#define PHONE_VID 0x05ac
#define PHONE_PID 0x12a8
#define SESSION L"CEProbe_A4L_IPUSB11_diag"
#define READY 0x49313152u
#define DONE  0x49313144u
enum { MATCH=0, NOT_TARGET=1, NO_NETWORK=2, NO_DATA_ALT=3, MALFORMED=4, ABI_ERROR=5 };
typedef struct {
    U status,config,number,alternate,in_addr,out_addr,in_size,out_size,alt_mask,config_count;
} Result;
typedef struct { volatile U tag; Result result; } Channel;

// WinCE 32-bit USB client ABI. Descriptors are wire-format bytes, not native WORDs.
// Compare ZCarlink ce_usb_ddk.h 5d7a6e6 and Microsoft USBDI documentation.
typedef struct { U bytes; B desc[7]; void *extended; } Endpoint;
typedef struct {
    U bytes; B desc[9]; void *extended; const Endpoint *endpoints;
} Interface;
typedef struct {
    U bytes; B desc[9]; void *extended; U count; const Interface *interfaces;
} Config;
typedef struct {
    U bytes; B desc[18]; const Config *configs,*active;
} Device;
typedef const Device *(*Info)(U);
typedef const Interface *(*Find)(const Device*,B,B);
#ifdef NEXT688
typedef U (*UsbNotifyFn)(void*,U,U*,U*,U*,U*);
typedef U (*UsbRegNotifyFn)(U,UsbNotifyFn,void*);
typedef U (*UsbUnregNotifyFn)(U,UsbNotifyFn,void*);
typedef struct {
    U bytes; U reserved1a[2]; UsbRegNotifyFn registerNotify; UsbUnregNotifyFn unregisterNotify; U reserved1b[2]; Find lookup; U reserved2[5]; Info info;
} UsbFns;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4 && sizeof(Endpoint)==16 &&
    sizeof(Interface)==24 && offsetof(Interface,endpoints)==20 &&
    sizeof(Config)==28 && sizeof(Device)==32 && offsetof(Device,active)==28 &&
    offsetof(UsbFns,registerNotify)==12 && offsetof(UsbFns,unregisterNotify)==16 &&
    offsetof(UsbFns,lookup)==28 && offsetof(UsbFns,info)==52 && sizeof(Result)==40,"CE ABI 6.88");
#elif defined(NEXT687)
typedef U (*UsbNotifyFn)(void*,U,U*,U*,U*,U*);
typedef U (*UsbRegNotifyFn)(U,UsbNotifyFn,void*);
typedef struct {
    U bytes; U reserved1a[2]; UsbRegNotifyFn registerNotify; U reserved1b[3]; Find lookup; U reserved2[5]; Info info;
} UsbFns;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4 && sizeof(Endpoint)==16 &&
    sizeof(Interface)==24 && offsetof(Interface,endpoints)==20 &&
    sizeof(Config)==28 && sizeof(Device)==32 && offsetof(Device,active)==28 &&
    offsetof(UsbFns,registerNotify)==12 && offsetof(UsbFns,lookup)==28 &&
    offsetof(UsbFns,info)==52 && sizeof(Result)==40,"CE ABI 6.87");
#else
typedef struct {
    U bytes; U reserved1[6]; Find lookup; U reserved2[5]; Info info;
} UsbFns;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4 && sizeof(Endpoint)==16 &&
    sizeof(Interface)==24 && offsetof(Interface,endpoints)==20 &&
    sizeof(Config)==28 && sizeof(Device)==32 && offsetof(Device,active)==28 &&
    offsetof(UsbFns,lookup)==28 && offsetof(UsbFns,info)==52 && sizeof(Result)==40,"CE ABI");
#endif
typedef U (*Describe)(U,U,const B*,U,Result*);
typedef U (*Inspect)(U,const UsbFns*,const Interface*,Result*);
typedef U (*Attach)(U,const UsbFns*,const Interface*,const C*,U*,const void*,U);
extern U CreateFileMappingW(U,void*,U,U,U,const C*);
extern Channel *MapViewOfFile(U,U,U,U,U);
extern U UnmapViewOfFile(void*),CloseHandle(U);
