// Configuration 5, second callback only. The link and plist state machines
// are shared with 1.8. Never use the obsolete configuration 3 stop flag or
// reinterpret the driver table as another struct. All wire data stays local.
typedef Host19 LinkHost;
typedef Session20 LinkState;
static U be16word(const B *p) {
    return ((U)p[0]<<24)|((U)p[1]<<16)|((U)p[2]<<8)|p[3];
}
static int stopped16(const LinkState *x) { return stop19(&x->after); }

// Map the shared CE transfer result to the existing link17 error numbers.
// wait22 accepts NCM-sized reads, so additionally enforce the mux slice bound.
static U transfer17(const LinkHost *a,U pipe,B *buffer,U input,LinkState *x,U *cleanup,
                    U length,U *received) {
    if(*cleanup || stopped16(x)) return 9;
    U size=input?512:length;
    if(!size || size>512) return input?17:13;
    if(input) for(U i=0;i<size;i++) buffer[i]=0;
    Rx22 io;
    io.usb=io.os=0;
    U count=0;
    U t=a->bulk(pipe,0,0,input?0x380:0x100,size,buffer,0);
    U rc=wait22(a,t,&x->after,&io,cleanup,5,&count);
    if(io.usb) x->controlUSB=io.usb;
    if(io.os) x->controlOS=io.os;
    if(rc==9) return 9;
    if(rc==11) return 19;
    if(rc==5) return input?14:10;
    if(rc==6) return input?15:11;
    if(rc==8 || count>size || (!rc && !input && count!=length)) return input?17:13;
    if(rc) return input?16:12;
    *received=count;
    return 0;
}
#ifdef NEXT65
static U host65;
#endif
#ifdef NEXT616
static U ncm3InPipe;
static B ncmHostMac[6];
#endif
#ifdef PAIR46
#include "words44.h"
#include "pair46.h"
static int confirmed39(const LinkState *x) {
    return x->muxResult==1 && x->muxMajor==2 && x->link.result==1 &&
           x->pair.result==1 && x->pair.encQueryOk==1 && x->pair.stopSessOk==1 &&
           x->pair.tlsClosed==1 && x->query.closed==1 && x->pair.dllWiped==1;
}
#else
#include "link17.h"
static int confirmed39(const LinkState *x) {
    return x->muxResult==1 && x->muxMajor==2 && x->link.result==1 &&
           x->query.result==1 && x->query.closed==1;
}
#endif
