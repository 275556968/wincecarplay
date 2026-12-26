// A single usbmux v2 stream. TYPE18 permits one fixed plist payload per build.
// The host table and the owner of the stop flag differ across configurations.
#ifndef CONTROL39
typedef Host16 LinkHost;
typedef Snapshot LinkState;
#endif
#include "words44.h"

#ifdef TYPE18
#include "query18.h"
#endif
static U link17(const LinkHost *a,U tx,U rx,B *b,LinkState *s,U *cleanup) {
    Link17 *l=&s->link;
    U start=GetTickCount(),sent=0,received=0,ack=0xffff,next=0;
    // SETUP, SYN, receive SYN+ACK, ACK, close this mux stream via RST.
    for(U stage=1;stage<=5;stage++) {
        l->stage=stage;
#ifdef CONTROL39
        s->after.step=stage==5?16:15;
#else
        s->step=9+stage;
#endif
        if(stopped16(s)) return 9;
        if(GetTickCount()-start>=3500) return 3;
#ifdef TYPE18
        if(stage==5) {
            s->query.result=query18(a,tx,rx,b,s,cleanup,ack,next);
            return 1;
        }
#endif
        if(stage!=3) {
            U n=stage==1?17:36;
            for(U j=0;j<36;j++) b[j]=0;
            put32link(b,stage==1?2:6);
            put32link(b+4,n); put32link(b+8,0xfeedface);
            put16link(b+12,stage<3?stage-1:stage-2); put16link(b+14,ack);
            if(stage==1) b[16]=7;
            else {
                put16link(b+16,1); put16link(b+18,62078);
                put32link(b+20,stage==2?0:1); put32link(b+24,next);
                b[28]=0x50; b[29]=stage==2?2:stage==4?16:4;
                put16link(b+30,512);
            }
            U count=0,io=transfer17(a,tx,b,0,s,cleanup,n,&count);
            if(io) { l->io=io; return io==9?9:io==11?3:2; }
            sent+=count; l->tx=sent;
            continue;
        }
        // Keep at most one partial frame in the unused part of the TX half.
        B *frame=b+64;
        U have=0,need=16,ctrl=0,accepted=0;
        for(U read=0;read<4 && !accepted;read++) {
            if(GetTickCount()-start>=3500) return 3;
            U count=0,io=transfer17(a,rx,b+512,1,s,cleanup,0,&count);
            l->reads=read+1;
            if(io) { l->io=io; return io==9?9:io==15?3:2; }
            received+=count; l->rx=received;
            for(U j=0;j<count;j++) {
                frame[have++]=b[512+j];
                if(have==16) {
                    need=be16word(frame+4);
                    U marker=be16word(frame+8);
                    if(need<16 || need>448 || (marker!=0xfaceface && marker!=0xfeedface)) return 4;
                }
                if(have!=need) continue;
                U type=be16word(frame);
                if(type==1 && ctrl<3) {
                    l->control=++ctrl;
                    have=0; need=16; continue;
                }
                if(type!=6 || need<36 || (frame[28]>>4)<5 ||
                    16+4u*(frame[28]>>4)!=need) return 4;
                if(get16link(frame+16)!=62078 || get16link(frame+18)!=1) return 5;
                U flags=frame[29];
                l->flags=flags;
                if(flags&4) return 6;
                if(flags!=0x12 || be16word(frame+24)!=1 || j+1!=count) return 7;
                ack=get16link(frame+12);
                next=be16word(frame+20)+1;
                accepted=1;
                break;
            }
        }
        if(!accepted) return 8;
    }
    return 1;
}
