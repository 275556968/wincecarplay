// The caller owns the USBD descriptor tree for this call. HELLO16 and RX22
// open pipes only for bounded operations, without persistent references.
#include "abi.h"
#include "live.h"
#ifdef NEXT685
#include "usb685_install.h"
#endif
#ifdef NEXT688
#define USB_CLOSE_DEVICE_687 1u
#ifdef NEXT691
#define USB688_SLOTS 32u
#define USB688_FREE 0u
#define USB688_IN_CALL 1u
#define USB688_IN_CALL_CLOSED 2u
#define USB688_ACCEPTED 3u
#define USB688_FREEING 4u
typedef struct {
    volatile U handle;
    volatile U state;
} UsbSlot688;
static UsbSlot688 usbSlot688[USB688_SLOTS];
static U usb688_notify(void *ctx, U code, U *p1, U *p2, U *p3, U *p4) {
    (void)p1; (void)p2; (void)p3; (void)p4;
    if (code == USB_CLOSE_DEVICE_687 && ctx) {
        UsbSlot688 *slot = (UsbSlot688 *)ctx;
        if (InterlockedCompareExchange(&slot->state, USB688_IN_CALL_CLOSED, USB688_IN_CALL) == USB688_IN_CALL) {
            return 1u;
        }
        if (InterlockedCompareExchange(&slot->state, USB688_FREEING, USB688_ACCEPTED) == USB688_ACCEPTED) {
            slot->handle = 0u;
            (void)InterlockedCompareExchange(&slot->state, USB688_FREE, USB688_FREEING);
            return 1u;
        }
        return 1u;
    }
    return 0u;
}
static int usb688_is_closed(U handle) {
    if (!handle) return 0;
    for (U i = 0u; i < USB688_SLOTS; i++) {
        if (usbSlot688[i].handle == handle && usbSlot688[i].state == USB688_IN_CALL_CLOSED) {
            return 1;
        }
    }
    return 0;
}
static UsbSlot688 *usb688_alloc_slot(U handle) {
    for (U i = 0u; i < USB688_SLOTS; i++) {
        if (InterlockedCompareExchange(&usbSlot688[i].state, USB688_IN_CALL, USB688_FREE) == USB688_FREE) {
            usbSlot688[i].handle = handle;
            return &usbSlot688[i];
        }
    }
    return 0;
}
static void usb688_free_slot(UsbSlot688 *slot) {
    if (!slot) return;
    slot->handle = 0u;
    slot->state = USB688_FREE;
}
#else
typedef struct {
    volatile U handle;
    volatile U closed;
} UsbSlot688;
static UsbSlot688 usbSlot688[8];
static U usb688_notify(void *ctx, U code, U *p1, U *p2, U *p3, U *p4) {
    (void)p1; (void)p2; (void)p3; (void)p4;
    if (code == USB_CLOSE_DEVICE_687 && ctx) {
        ((UsbSlot688 *)ctx)->closed = 1u;
        return 1u;
    }
    return 0u;
}
static int usb688_is_closed(U handle) {
    if (!handle) return 0;
    for (U i = 0u; i < 8u; i++) {
        if (usbSlot688[i].handle == handle) return usbSlot688[i].closed ? 1 : 0;
    }
    return 0;
}
static UsbSlot688 *usb688_alloc_slot(U handle) {
    for (U i = 0u; i < 8u; i++) {
        if (InterlockedCompareExchange(&usbSlot688[i].handle, handle, 0u) == 0u) {
            usbSlot688[i].closed = 0u;
            return &usbSlot688[i];
        }
    }
    return 0;
}
static void usb688_free_slot(UsbSlot688 *slot) {
    if (!slot) return;
    slot->closed = 0u;
    slot->handle = 0u;
}
#endif
#endif
#ifdef MODE19
#include "mode19.h"
#elif defined(HELLO16)
#include "hello16.h"
#endif
#ifdef CFG13
#include "config13.h"
#endif
#ifdef MATCH14
// Record the interface passed by the OS separately from the active configuration.
static void binding14(const Interface *i,Snapshot *s) {
    if(!i) return;
    s->boundSize=i->bytes;
    s->boundKind=3;
    if(i->bytes!=28 && i->bytes!=24 && i->bytes!=32) return;
    const B *d=i->desc;
    if(d[0]!=9 || d[1]!=4) return;
    s->boundNumber=d[2]; s->boundAlt=d[3];
    if(d[5]==255 && d[6]==253 && d[7]==1) s->boundKind=1;
    if(d[5]==6 && d[6]==1 && d[7]==1) s->boundKind=2;
}
// lpConfigs is a documented array. Only examine the four standard headers if
// the OS selected a member of that exact array with the verified CE6 stride.
// Never follow any additional pointers inside those configuration wrappers.
static U cache14(const Device *d,const Config *cfg) {
    typedef struct { U bytes; B desc[9],opaque[19]; } CachedConfig;
    _Static_assert(sizeof(CachedConfig)==32,"CE6 size from IC01");
    if(d->desc[17]!=4 || !d->configs || cfg->bytes!=32) return 0;
    const CachedConfig *items=(const void*)d->configs;
    if(((U)items&3) || (U)items>0xffffff7fu) return 0;
    U index=(U)cfg-(U)items;
    if(index>=128 || index%32 || cfg->desc[5]!=1+index/32) return 0;
    static const B lengths[]={39,149,62,117},counts[]={1,3,2,3};
    U mask=0;
    for(U j=0;j<4;j++) {
        if(items[j].bytes!=32) break;
        const B *h=items[j].desc;
        if(h[0]!=9 || h[1]!=2 || h[2]!=lengths[j] || h[3] ||
           h[4]!=counts[j] || h[5]!=j+1 || !(h[7]&128)) break;
        mask|=1u<<j;
    }
    return mask;
}
#endif

static U cached(U h,const UsbFns *f,Snapshot *s
#ifdef SWITCH20
    ,Session20 *session
#endif
) {
    if(!h || !f) return BAD_TABLE12;
    U bytes=f->bytes;
    s->apiBytes=bytes;
    if(bytes<sizeof(UsbFns) || bytes>4096 || bytes%4 || !f->info) return BAD_TABLE12;
    s->step=2;
    const Device *d=f->info(h);
    if(!d) return BAD_DEVICE12;
    s->deviceBytes=d->bytes;
    if(d->bytes!=sizeof(Device) || d->desc[0]!=18 || d->desc[1]!=1) return BAD_DEVICE12;
    if((d->desc[8]|(d->desc[9]<<8))!=PHONE_VID ||
       (d->desc[10]|(d->desc[11]<<8))!=PHONE_PID) return WRONG12;
    s->configs=d->desc[17];
    s->deviceClass=d->desc[4];
    s->step=3;
    const Config *cfg=d->active;
    if(!cfg) return NO_ACTIVE12;
    s->configBytes=cfg->bytes;
#ifdef CFG13
#ifdef MATCH14
    if(cfg->bytes==32 && cfg->desc[0]==9 && cfg->desc[1]==2)
        s->cacheMask=cache14(d,cfg);
#endif
    U status=configuration13(d,f,cfg,s);
#ifdef MODE19
    if(status==VALID12 && s->gate==OPEN12 && !s->mode.stop)
        s->mode.result=inspect19(h,f,d,cfg,s
#ifdef SWITCH20
            ,session
#endif
        );
#elif defined(HELLO16)
    if(status==VALID12 && s->gate==OPEN12 && !s->hello.stop)
        s->hello.result=version16(h,f,d,cfg,s);
#endif
    return status;
#else
    if(cfg->bytes!=sizeof(Config) || cfg->desc[0]!=9 || cfg->desc[1]!=2 ||
       !cfg->desc[5] || !cfg->desc[4] || !(cfg->desc[2]|cfg->desc[3])) return BAD_CONFIG12;
    s->config=cfg->desc[5];
    s->interfaces=cfg->desc[4];
    s->total=cfg->desc[2]|(cfg->desc[3]<<8);
    // Ask only for the captured default interface in configuration 4.
    if(cfg->desc[5]==4 && cfg->desc[4]==3 && f->lookup) {
        s->step=4;
        const Interface *i=f->lookup(d,2,0);
        s->net=2; // not confirmed
        if(i && i->bytes==sizeof(Interface) && i->desc[0]==9 && i->desc[1]==4 &&
           i->desc[2]==2 && !i->desc[3] && i->desc[5]==255 && i->desc[6]==253 &&
           i->desc[7]==1) s->net=1;
    }
    return VALID12;
#endif
}
#if defined(NEXT687) && !defined(NEXT688)
#define USB_CLOSE_DEVICE_687 1u
static U usb687_notify(void *ctx, U code, U *p1, U *p2, U *p3, U *p4) {
    (void)ctx; (void)p1; (void)p2; (void)p3; (void)p4;
    return code == USB_CLOSE_DEVICE_687 ? 1u : 0u;
}
#endif
U USBDeviceAttach(U handle,const UsbFns *api,const Interface *bound,const C *id,
                  U *accept,const void *settings,U reserved) {
    (void)bound; (void)id; (void)settings; (void)reserved;
    if(!accept) return 0;
    *accept=0;
#ifdef NEXT685
    int apple685 = usb685_apple_device(handle, api);
#endif
    U map=CreateFileMappingW(0xffffffff,0,4,0,LIVE_BYTES,LIVE_MAP);
    if(!map) return 0;
    Snapshot *s=(void*)MapViewOfFile(map,2,0,0,LIVE_BYTES);
    U ok=0;
    if(s) {
#ifdef SWITCH20
        Session20 *session=(Session20*)s;
        // Claim exactly one callback per slot even if attachment overlaps.
        if(s->step) s=&session->after;
        if(s->gate==OPEN12 && InterlockedCompareExchange(&s->step,1,0)==0) {
#ifdef NEXT688
            UsbSlot688 *slot688 = usb688_alloc_slot(handle);
            U reg688 = 0u;
            if (slot688 && api && api->bytes >= sizeof(UsbFns) && api->registerNotify) {
                reg688 = api->registerNotify(handle, usb688_notify, slot688) ? 1u : 0u;
            }
            U result=cached(handle,api,s,session);
#else
            U result=cached(handle,api,s,session);
#endif
#else
        if(s->gate==OPEN12 && !s->step) {
            s->step=1;
            U result=cached(handle,api,s);
#endif
#ifdef MATCH14
            if(result==VALID12) binding14(bound,s);
#endif
            s->status=result;
#ifdef PAIR46
            if(s==&session->after) {
                volatile B *kp=(volatile B*)&session->pairPre;
                for(U wi=0;wi<sizeof(session->pairPre);wi++) kp[wi]=0;
            }
#endif
#ifdef NEXT691
            if (result==VALID12 && reg688 && slot688 &&
                InterlockedCompareExchange(&slot688->state, USB688_ACCEPTED, USB688_IN_CALL) == USB688_IN_CALL) {
                *accept=1u;
                session->usbAcceptFlags687 |= (s==&session->after) ?
                    (N687_UA_AFTER_NOTIFY | N687_UA_AFTER_ACCEPT) :
                    (N687_UA_FIRST_NOTIFY | N687_UA_FIRST_ACCEPT);
                session->timing640.net687[N687_UsbAcceptFlags]=session->usbAcceptFlags687;
            } else {
                if (slot688 && slot688->state == USB688_IN_CALL_CLOSED) {
                    session->timing640.net688[N688_UsbDetachNotify]++;
                } else if (reg688 && slot688 &&
                    api && api->bytes >= sizeof(UsbFns) && api->unregisterNotify) {
                    (void)api->unregisterNotify(handle, usb688_notify, slot688);
                }
                if (slot688) usb688_free_slot(slot688);
            }
#elif defined(NEXT688)
            if (slot688 && slot688->closed) {
                session->timing640.net688[N688_UsbDetachNotify]++;
            }
            if (result==VALID12 && reg688 && slot688 && !slot688->closed) {
                *accept=1u;
                session->usbAcceptFlags687 |= (s==&session->after) ?
                    (N687_UA_AFTER_NOTIFY | N687_UA_AFTER_ACCEPT) :
                    (N687_UA_FIRST_NOTIFY | N687_UA_FIRST_ACCEPT);
                session->timing640.net687[N687_UsbAcceptFlags]=session->usbAcceptFlags687;
            } else {
                if (reg688 && slot688 && !slot688->closed &&
                    api && api->bytes >= sizeof(UsbFns) && api->unregisterNotify) {
                    (void)api->unregisterNotify(handle, usb688_notify, slot688);
                }
                if (slot688 && (!reg688 || !*accept)) usb688_free_slot(slot688);
            }
#elif defined(NEXT687)
            if(result==VALID12 && api && api->bytes>=sizeof(UsbFns) &&
               api->registerNotify && api->registerNotify(handle,usb687_notify,0)) {
                *accept=1u;
                session->usbAcceptFlags687 |= (s==&session->after) ?
                    (N687_UA_AFTER_NOTIFY | N687_UA_AFTER_ACCEPT) :
                    (N687_UA_FIRST_NOTIFY | N687_UA_FIRST_ACCEPT);
                session->timing640.net687[N687_UsbAcceptFlags]=session->usbAcceptFlags687;
            }
#endif
            s->gate=DONE12;
            ok=result==VALID12;
        }
#ifdef NEXT685
        else if (apple685 && (s->gate == OPEN12 || session->first.step || session->after.step)) {
            /* A composite iPhone exposes several interfaces.  The primary
               callback owns the CarPlay session; accept the remaining Apple
               interfaces as already claimed so WinCE does not ask for a
               driver name for them. */
#ifdef NEXT691
            UsbSlot688 *eslot = usb688_alloc_slot(handle);
            if (eslot && api && api->bytes >= sizeof(UsbFns) && api->registerNotify &&
                api->registerNotify(handle, usb688_notify, eslot) &&
                InterlockedCompareExchange(&eslot->state, USB688_ACCEPTED, USB688_IN_CALL) == USB688_IN_CALL) {
                U cnt = (session->usbAcceptFlags687 >> 4) & 0x0fu;
                if (cnt < 15u) cnt++;
                session->usbAcceptFlags687 = (session->usbAcceptFlags687 & 0x0fu) | (cnt << 4);
                session->timing640.net687[N687_UsbAcceptFlags] = session->usbAcceptFlags687;
                *accept = 1u;
                ok = 1u;
            } else if (eslot) {
                usb688_free_slot(eslot);
            }
#elif defined(NEXT688)
            UsbSlot688 *eslot = usb688_alloc_slot(handle);
            if (eslot && api && api->bytes >= sizeof(UsbFns) && api->registerNotify &&
                api->registerNotify(handle, usb688_notify, eslot)) {
                U cnt = (session->usbAcceptFlags687 >> 4) & 0x0fu;
                if (cnt < 15u) cnt++;
                session->usbAcceptFlags687 = (session->usbAcceptFlags687 & 0x0fu) | (cnt << 4);
                session->timing640.net687[N687_UsbAcceptFlags] = session->usbAcceptFlags687;
                *accept = 1u;
                ok = 1u;
            } else if (eslot) {
                usb688_free_slot(eslot);
            }
#elif defined(NEXT687)
            if (api && api->bytes >= sizeof(UsbFns) && api->registerNotify &&
                api->registerNotify(handle, usb687_notify, 0)) {
                U cnt = (session->usbAcceptFlags687 >> 4) & 0x0fu;
                if (cnt < 15u) cnt++;
                session->usbAcceptFlags687 = (session->usbAcceptFlags687 & 0x0fu) | (cnt << 4);
                session->timing640.net687[N687_UsbAcceptFlags] = session->usbAcceptFlags687;
                *accept = 1u;
                ok = 1u;
            }
#else
            *accept = 1u;
            ok = 1u;
#endif
        }
#endif
#ifdef SWITCH20
        UnmapViewOfFile(session);
#else
        UnmapViewOfFile(s);
#endif
    }
    CloseHandle(map);
    return ok;
}
int entry(U module,U reason,void *reserved) {
    (void)module; (void)reason; (void)reserved; return 1;
}

