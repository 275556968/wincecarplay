// CE USB_FUNCS, through lpCloseTransfer only. Do not use the optional tail.
// Device handles, callbacks and transfer buffers never come from the shared map.
typedef struct {
    UsbFns prefix; U gap14[9];
    U (*open)(U,const B*);
    U gap24[2]; U (*close)(U);
    U gap27[2]; U (*bulk)(U,void*,void*,U,U,B*,U);
    U gap30[2]; U (*complete)(U); U (*status)(U,U*,U*); U gap34;
    U (*abort)(U,U); U (*release)(U);
} Host16;
_Static_assert(offsetof(Host16,open)==92 && offsetof(Host16,close)==104 &&
    offsetof(Host16,bulk)==116 && offsetof(Host16,complete)==128 &&
    offsetof(Host16,status)==132 && offsetof(Host16,abort)==140 &&
    offsetof(Host16,release)==144,"USBDI transfer table");
extern U GetLastError(void),GetTickCount(void);
extern void Sleep(U);
extern void *LocalAlloc(U,U),*LocalFree(void*);
enum { NO_WAIT16=0x100, IN16=0x80, SHORT_OK16=0x200 };
static U be16word(const B *p) {
    return ((U)p[0]<<24)|((U)p[1]<<16)|((U)p[2]<<8)|p[3];
}
static int stopped16(const Snapshot *s) { return s->gate!=OPEN12 || s->hello.stop; }

// A NULL completion routine with USB_NO_WAIT permits polling without leaving
// a callback address in an unloadable DLL. Abort synchronously before release.
#ifdef LINK17
static U transfer17(const Host16 *a,U pipe,B *buffer,U input,Snapshot *s,U *cleanup,
                    U length,U *received) {
#else
static U transact16(const Host16 *a,U pipe,B *buffer,U input,Snapshot *s,U *cleanup) {
#endif
    Hello16 *r=&s->hello;
    if(stopped16(s)) return 9;
    U flags=NO_WAIT16|(input?(IN16|SHORT_OK16):0);
#ifdef LINK17
    U size=input?512:length;
#else
    U size=input?512:20;
#endif
    U t=a->bulk(pipe,0,0,flags,size,buffer,0);
    if(!t) { r->osError=GetLastError(); return input?14:10; }
    U start=GetTickCount(),count=0,error=0,result=0;
    for(U tick=0;!a->complete(t);tick++) {
        if(stopped16(s) || tick>=300 || GetTickCount()-start>=1500) {
            result=stopped16(s)?9:input?15:11;
            if(!a->abort(t,0)) *cleanup|=1;
            break;
        }
        Sleep(5);
    }
    if(!result) {
        if(!a->status(t,&count,&error)) { r->osError=GetLastError(); result=input?16:12; }
        else {
#ifdef LINK17
            if(received) *received=count;
            else
#endif
            if(input) r->rx=count; else r->tx=count;
            r->usbError=error;
            if(error) result=input?16:12;
#ifdef LINK17
            else if(count>size || !count || (length && count!=length)) result=input?17:13;
#else
            else if(count!=20) result=input?17:13;
#endif
        }
    }
    if(!a->release(t)) { *cleanup|=2; if(!result) result=19; }
    return result;
}
#ifdef LINK17
#include "link17.h"
static U transact16(const Host16 *a,U pipe,B *buffer,U input,Snapshot *s,U *cleanup) {
    return transfer17(a,pipe,buffer,input,s,cleanup,20,0);
}
#endif
static U version16(U h,const UsbFns *api,const Device *dev,const Config *cfg,Snapshot *s) {
    const Host16 *a=(const Host16*)api;
    Hello16 *r=&s->hello;
    s->step=5;
    if(dev->desc[17]!=4 || cfg->bytes!=32 || cfg->desc[5]!=3 ||
       cfg->desc[4]!=2 || cfg->desc[2]!=62 || cfg->desc[3]) return 2;
    if(api->bytes!=172 || !api->lookup || !a->open || !a->close || !a->bulk ||
       !a->complete || !a->status || !a->abort || !a->release) return 3;
    const Interface *i=api->lookup(dev,1,0);
    if(!i || i->bytes!=28 || i->desc[0]!=9 || i->desc[1]!=4 || i->desc[2]!=1 ||
       i->desc[3] || i->desc[4]!=2 || i->desc[5]!=255 || i->desc[6]!=254 ||
       i->desc[7]!=2) return 4;
    const Endpoint *ep=i->endpoints;
    const B *in=0,*out=0;
    U packet=0,stride=0;
    if((U)ep<65536 || ((U)ep&3) || (U)ep>0xffffffbfu) return 5;
    for(U j=0;j<2;j++) {
        U n=ep->bytes;
        if(!j) r->epBytes=n;
        if((n!=16 && n!=20) || (j && n!=stride)) return 5;
        stride=n;
        const B *d=ep->desc;
        U m=d[4]|(d[5]<<8);
        if(d[0]!=7 || d[1]!=5 || d[3]!=2 || (m!=512 && m!=64) || (j && packet!=m)) return 5;
        packet=m;
        if(d[2]==0x85) in=d;
        else if(d[2]==0x04) out=d;
        else return 5;
        if(!j) ep=(const Endpoint*)((const B*)ep+n);
    }
    if(!in || !out) return 5;
    r->inAddr=0x85; r->outAddr=4; r->packet=packet;
    if(stopped16(s)) return 9;
    // Separate, zeroed TX and RX regions. Never mistake the request for a reply.
#ifdef TYPE18
    B *buf=LocalAlloc(0x40,3072);
#else
    B *buf=LocalAlloc(0x40,1024);
#endif
    if(!buf) { r->osError=GetLastError(); return 6; }
    buf[7]=20; buf[11]=2;
    s->step=6;
    U result=0,cleanup=0,tx=0,rx=a->open(h,in);
    if(!rx) { r->osError=GetLastError(); result=7; }
    else {
        tx=a->open(h,out);
        if(!tx) { r->osError=GetLastError(); result=8; }
    }
    if(!result) {
        s->step=7;
        result=transact16(a,tx,buf,0,s,&cleanup);
    }
    if(!result) {
        s->step=8;
        result=transact16(a,rx,buf+512,1,s,&cleanup);
    }
    if(!result) {
        B *p=buf+512;
        U major=be16word(p+8),minor=be16word(p+12);
        if(be16word(p)!=0 || be16word(p+4)!=20 || (major!=1 && major!=2)) result=18;
        else {
            r->major=major; r->minor=minor; result=1;
#ifdef LINK17
            if(major==2 && !minor)
                s->link.result=link17(a,tx,rx,buf,s,&cleanup);
#endif
        }
    }
    s->step=9;
    if(tx && !a->close(tx)) cleanup|=4;
    if(rx && !a->close(rx)) cleanup|=8;
    // If the OS can't confirm transfer AND pipe retirement, retain the allocation
    // rather than letting pending I/O reference freed storage.
    if((cleanup&3) && (cleanup&12)) cleanup|=16;
    else if(LocalFree(buf)) cleanup|=32;
    r->cleanup=cleanup;
    return result;
}

