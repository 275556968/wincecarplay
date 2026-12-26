// CE USB_FUNCS with the same 172-byte table measured on this device.
// ND25 and NET634 can open a network OUT pipe. No filter changes or async callbacks.
_Static_assert(offsetof(Host19,getAlt)==60 && offsetof(Host19,setAlt)==64 &&
    offsetof(Host19,open)==92 && offsetof(Host19,close)==104 &&
    offsetof(Host19,bulk)==116,"CE interface and bulk table");

// scan19 already validated descriptor extents. Require both measured CDC
// unions, inactive alternatives and the exact full-size bulk endpoints.
// Copy only the two IN descriptors before the next control transfer.
#ifdef COMBO28
#include "combo28.h"
#endif
static int profile22(const B *p,U n,B ep[][8]) {
    U mask=0,slot=2;
    for(U k=0;k<2;k++) {
        Port21 port;
        port.association=port.notify=port.version=port.caps=0;
#ifdef NEXT644
        pair21(p,n,&port,3+2*k);
#ifdef NEXT692
        if(port.association!=1 || port.version!=256 || (port.caps&59u)!=59u ||
#else
        if(port.association!=1 || port.version!=256 || port.caps!=187 ||
#endif
           port.notify!=(k?0u:135u) || port.data!=4+2*k || port.alt!=1 ||
           port.bulkIn!=136+k || port.bulkOut!=6+k || port.inSize!=512 || port.outSize!=512)
            return 0;
#else
        pair21(p,n,&port,2+2*k);
        if(port.association!=1 || port.version!=256 || port.caps!=187 ||
           port.notify!=(k?0u:134u) || port.data!=3+2*k || port.alt!=1 ||
           port.bulkIn!=135+k || port.bulkOut!=5+k || port.inSize!=512 || port.outSize!=512)
            return 0;
#endif
    }
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]==4) {
            slot=2;
#ifdef NEXT644
            if(d[2]!=4 && d[2]!=6) continue;
            U k=d[2]==6;
#else
            if(d[2]!=3 && d[2]!=5) continue;
            U k=d[2]==5;
#endif
            if(d[5]!=10 || d[6] || d[7]>1 || d[3]>1 || d[4]!=2u*d[3]) return 0;
            U bit=1u<<(k+2*d[3]);
            if(mask&bit) return 0;
            mask|=bit;
            if(d[3]) slot=k;
        } else if(d[1]==5 && slot<2) {
            if(d[0]!=7 || d[3]!=2 || le16_21(d+4)!=512) return 0;
#ifdef NEXT644
            if(d[2]==136+slot) {
                for(U i=0;i<7;i++) ep[slot][i]=d[i];
                mask|=16u<<slot;
            } else if(d[2]!=6+slot) return 0;
#else
            if(d[2]==135+slot) {
                for(U i=0;i<7;i++) ep[slot][i]=d[i];
                mask|=16u<<slot;
            } else if(d[2]!=5+slot) return 0;
#endif
#if defined(ND25) || defined(NET634)
            else if(slot==1) {
                for(U i=0;i<7;i++) ep[2][i]=d[i];
                mask|=64;
            }
#endif
        }
    }
#if defined(ND25) || defined(NET634)
    return mask==127;
#else
#ifdef COMBO28
    endpoints28(p,n,ep);
#endif
    return mask==63;
#endif
}

// Recognize one complete unchained NTH16 / NDP16 without CRC. Reject
// overlapping data, truncated entries and unsupported layouts. No payload,
// addresses or sequence numbers are placed in the process-shared report.
#if !defined(PAIR46) || defined(KIT47)
static U parse22(const B *p,U n,Rx22 *r) {
    if(n<12 || le32_21(p)!=0x484d434e || le16_21(p+4)!=12) return 2;
    U total=le16_21(p+8),ndp=le16_21(p+10);
    if(total<28 || total>n || total>32764 || ndp<12 || (ndp&3) || ndp+8>total) return 3;
    const B *d=p+ndp;
    U len=le16_21(d+4);
    if(le32_21(d)!=0x304d434e || le16_21(d+6)) return 4;
    if(len<16 || (len&3) || ndp+len>total || le32_21(d+len-4)) return 3;
    U end=12,frames=0,v4=0,v6=0;
    for(U j=8;j<len-4;j+=4) {
        U at=le16_21(d+j),bytes=le16_21(d+j+2);
        if(at<end || bytes<14 || at+bytes>total || (at<ndp+len && at+bytes>ndp)) return 5;
        end=at+bytes;
        frames++;
        U eth=(p[at+12]<<8)|p[at+13];
        if(eth==0x86dd) v6++;
        if(eth==0x0800) v4++;
    }
    r->frames=frames; r->ipv6=v6; r->ipv4=v4;
    return 1;
}
#endif

#ifdef NEXT627
static U poll627;
#endif
#ifdef NEXT645
static void (*service645_fn)(void*);
static void *service645_ctx;
#endif
static U wait22(const Host19 *f,U t,Snapshot *s,Rx22 *r,U *cleanup,U phase,U *received) {
    if(!t) { r->os=GetLastError(); return 5; }
    U start=GetTickCount(),rc=0,count=0,error=0;
#ifdef NEXT627
    U limit=phase==5?(poll627?15u:1200u):500u;
#else
    U limit=phase==5?1200:500;
#endif
    for(U i=0;!f->complete(t);i++) {
        int stop=phase<6 && stop19(s);
        if(stop || i>=240 || GetTickCount()-start>=limit) {
            rc=stop?9:6;
            if(!f->abort(t,0)) *cleanup|=1;
            break;
        }
        Sleep(5);
#ifdef NEXT645
        if(phase==5 && service645_fn) service645_fn(service645_ctx);
#endif
    }
    if(!rc) {
        if(!f->status(t,&count,&error)) { r->os=GetLastError(); rc=7; }
        else if(error) { r->usb=error; rc=7; }
        else if(phase==5) {
            r->count=count; *received=count;
            if(!count || count>32768) rc=8;
        } else if(count!=(phase==2 || phase==6?0u:1u)) rc=8;
    }
    if(!f->release(t)) { *cleanup|=2; if(!rc) rc=11; }
    return rc;
}
static U alt22(const Host19 *f,U h,Snapshot *s,Rx22 *r,U *cleanup,B iface,B *buf,U phase) {
    buf[0]=255;
    U t=(phase==2 || phase==6)?f->setAlt(h,0,0,0x100,iface,phase==2):
                               f->getAlt(h,0,0,0x100,iface,buf);
    U rc=wait22(f,t,s,r,cleanup,phase,0);
    if(rc || phase==2 || phase==6) return rc;
    if(phase==1) r->before=buf[0];
    if(phase==3) r->active=buf[0];
    if(phase==7) r->after=buf[0];
    return buf[0]!=(phase==3)?10:0;
}

#ifdef TRAFFIC24
#include "traffic24.h"
#endif
#ifdef CONTROL39
#include "control39.h"
#endif
#if defined(COEX29) || defined(CONTROL39)
static U version28(const Host19*,U,Snapshot*,Session20*,B[][8],B*,U*);
#endif
#ifdef NET634
#include "host634.h"
#endif
static U port22(const Host19 *f,U h,Snapshot *s,Rx22 *r,B iface,B *ep,B *buf,U *cleanup,U *idle
#ifdef WAIT23
                ,volatile U *inMs
#ifdef CONTROL39
                ,Session20 *session,B endpoints[][8]
#endif
#ifdef TRAFFIC24
                ,Traffic24 *v
#ifdef NET634
                ,const B *txEp
#endif
#ifdef COEX29
                ,Session20 *session,B endpoints[][8]
#endif
#ifdef ND25
                ,const B *outEp,Nd25 *nd
#endif
#endif
#endif
) {
    r->before=r->active=r->after=256;
    r->stage=1;
    U rc=alt22(f,h,s,r,cleanup,iface,buf,1);
    if(rc || stop19(s)) return rc?rc:9;
    r->stage=2;
    // From this point even a failed status query may mean alt 1 was selected.
    rc=alt22(f,h,s,r,cleanup,iface,buf,2);
    if(!rc && !stop19(s)) {
        r->stage=3;
        rc=alt22(f,h,s,r,cleanup,iface,buf,3);
    }
    if(!rc && !stop19(s)) {
        r->stage=4;
        U pipe=f->open(h,ep);
        if(!pipe) { r->os=GetLastError(); rc=12; }
        else {
            r->pipe=1;
#ifdef NEXT616
            if(iface==3) ncm3InPipe=pipe;
#endif
#ifdef CONTROL39
            // The first NCM function often has no traffic before a session exists.
            // Keep its IN pipe open, without queuing a read until mux is retired.
            if(iface==3 && !stop19(s) && !*cleanup) {
                U since=GetTickCount();
                session->muxResult=version28(f,h,s,session,endpoints,buf,cleanup);
                session->controlMs=GetTickCount()-since;
                s->step=12;
                if(*cleanup || !confirmed39(session)) rc=14;
            }
            if(rc) { if(stop19(s)) rc=9; }
#if !defined(PAIR46) || defined(KIT47)
            else
#endif
#endif
#if !defined(PAIR46) || defined(KIT47)
            if(!stop19(s)) {
                r->stage=5;
#ifdef WAIT23
                U begin=GetTickCount();
#endif
#ifdef NET634
                rc=host634(f,h,pipe,txEp,s,buf,cleanup,v,begin,r);
                *inMs=GetTickCount()-begin;
#elif defined(PASSIVE630)
                rc=observe630(f,pipe,s,buf,cleanup,v,begin,r);
                *inMs=GetTickCount()-begin;
#else
                U t=f->bulk(pipe,0,0,0x380,32768,buf,0);
                U received=0;
                rc=wait22(f,t,s,r,cleanup,5,&received);
#ifdef WAIT23
                *inMs=GetTickCount()-begin;
#endif
#ifdef TRAFFIC24
                if(!rc) {
                    U layout=parse22(buf,received,r);
                    r->ntb=layout;
                    if(layout==1) {
                        inspect24(buf,received,v,GetTickCount()-begin);
#ifdef ND25
                        if(iface==5) {
                            Link25 link;
                            if(peer25(buf,&link) || more24(f,pipe,s,buf,cleanup,v,begin,&link))
                                neighbor25(f,h,pipe,outEp,s,buf,cleanup,&link,nd);
                        }
#else
#ifdef COEX29
                        // First receive retired, IN pipe stays open. No two transfers share a live buffer.
                        if(iface==5 && !stop19(s) && !*cleanup) {
                            U start=GetTickCount(),prior=v->checked;
                            session->preChecked=prior;
                            U status=version28(f,h,s,session,endpoints,buf,cleanup);
                            session->muxResult=status;
                            session->muxMs=GetTickCount()-start;
                            s->step=13;
                            if(!*cleanup && !stop19(s)) {
                                more24(f,pipe,s,buf,cleanup,v,GetTickCount());
                                session->postChecked=v->checked-prior;
                                session->postBlocks=v->blocks-1;
                            }
                        }
#else
                        if(iface==5) more24(f,pipe,s,buf,cleanup,v,begin);
#endif
#endif
                    }
                }
#else
                if(!rc) r->ntb=parse22(buf,received,r);
#endif
#endif
                if(rc==6) *idle=1;
            } else rc=9;
#endif
#ifdef NEXT617
            if(iface==3) ncm3InPipe=0;
#endif
#ifdef NET634
            if(!(*cleanup&3))
#endif
            if(!f->close(pipe)) *cleanup|=16;
        }
    } else if(!rc) rc=9;
    // Never issue another request on an unretired transfer or open pipe.
    if(!*cleanup) {
        U back=alt22(f,h,s,r,cleanup,iface,buf,6);
        if(!back) back=alt22(f,h,s,r,cleanup,iface,buf,7);
        r->restore=back?back:1;
        if(back) *cleanup|=32;
    } else *cleanup|=32;
    return rc?rc:1;
}
#ifdef COMBO28
// Retire each transfer before buffer reuse. Only CONTROL39 continues
// beyond version discovery. Never reuse the request as a reply.
static U version28(const Host19 *f,U h,Snapshot *s,Session20 *x,B ep[][8],B *buf,U *cleanup) {
    if(!ep[2][0]) return 2;
    s->step=14;
    x->muxStage=1;
    U in=f->open(h,ep[2]);
    if(!in) { x->muxOS=GetLastError(); return 3; }
    x->muxStage=2;
    U out=f->open(h,ep[3]),rc=0;
    if(!out) { x->muxOS=GetLastError(); rc=4; }
    for(U i=0;i<532;i++) buf[i]=0;
    buf[7]=20; buf[11]=2;
    for(U j=0;j<2 && !rc;j++) {
        if(stop19(s)) { rc=9; break; }
        x->muxStage=3+j;
        Rx22 io;
        io.usb=io.os=0;
        U count=0;
        U t=f->bulk(j?in:out,0,0,j?0x380:0x100,j?512:20,j?buf+20:buf,0);
        rc=wait22(f,t,s,&io,cleanup,5,&count);
        x->muxUSB=io.usb; x->muxOS=io.os;
        if(j) x->muxRX=count; else x->muxTX=count;
        if(!rc && count!=20) rc=8;
    }
    if(!rc) {
        x->muxStage=5;
        B *p=buf+20;
        U valid=p[7]==20 && (p[11]==1 || p[11]==2);
        for(U i=0;i<16;i++) if(i!=7 && i!=11 && p[i]) valid=0;
        if(valid) { x->muxMajor=p[11]; rc=1; }
        else rc=10;
    }
#ifdef CONTROL39
    if(rc==1 && x->muxMajor==2 && !*cleanup && !stop19(s)) {
#ifdef NEXT65
        host65=h;
#endif
        x->link.result=link17(f,out,in,buf,x,cleanup);
#ifdef NEXT617
        host65=0;
#endif
    }
#if defined(PUBLIC40) || defined(FLOW44) || defined(PAIR46)
    // Never touch a buffer still owned by a pending USB transfer.
    _Static_assert(1024+2*4096<=32768,"control scratch allocation");
    if(!(*cleanup&3)) {
        volatile B *scratch=buf;
        for(U i=0;i<1024+2*4096;i++) scratch[i]=0;
    }
#endif
#endif
    if(out && !f->close(out)) *cleanup|=16;
    if(!f->close(in)) *cleanup|=16;
    return rc;
}
#endif
static void receive22(const Host19 *f,U h,Snapshot *s,Session20 *x,B ep[][8],U *cleanup) {
#ifdef PASSIVE630
    const U first=1; // Only interface 5. Interface 3 remains untouched.
#else
    const U first=0;
#endif
    if(!f->getAlt || !f->setAlt || !f->open || !f->close || !f->bulk) {
        x->rx[first].result=3; return;
    }
    B *buf=LocalAlloc(0x40,32768);
    if(!buf) { x->rx[first].result=4; return; }
#ifdef NEXT644
    if(!stop19(s) && !*cleanup) {
        U since=GetTickCount();
        x->muxResult=version28(f,h,s,x,ep,buf,cleanup);
        x->controlMs=GetTickCount()-since;
        s->step=12;
    }
#endif
#ifdef KIT47
    // Pairing can take more than 3 seconds. Each port still has its own bound.
    for(U j=0;j<2 && !stop19(s) && !*cleanup;j++) {
#else
    U start=GetTickCount();
    for(U j=first;j<2 && !stop19(s) && GetTickCount()-start<3000;j++) {
#endif
        s->step=12+j;
        Rx22 *r=x->rx+j;
        U idle=0;
#ifdef WAIT23
        U begin=GetTickCount();
#ifdef NEXT644
        U rc=port22(f,h,s,r,4+2*j,ep[j],buf,cleanup,&idle,&x->inMs[j]
#else
        U rc=port22(f,h,s,r,3+2*j,ep[j],buf,cleanup,&idle,&x->inMs[j]
#endif
#ifdef CONTROL39
                    ,x,ep
#endif
#ifdef TRAFFIC24
                    ,x->traffic+j
#ifdef NET634
                    ,ep[2]
#endif
#ifdef COEX29
                    ,x,ep
#endif
#ifdef ND25
                    ,ep[2],&x->nd
#endif
#endif
        );
        x->portMs[j]=GetTickCount()-begin;
#else
        U rc=port22(f,h,s,r,3+2*j,ep[j],buf,cleanup,&idle);
#endif
        r->result=rc;
        if(*cleanup || (rc!=1 && !idle)) break;
#if defined(COMBO28) && !defined(COEX29) && !defined(CONTROL39)
        if(j==1 && rc==1 && !stop19(s) && GetTickCount()-start<6500)
            x->muxResult=version28(f,h,s,x,ep,buf,cleanup);
#endif
#if defined(PAIR46) && !defined(KIT47)
        break;
#endif
    }
#ifdef KIT47
    if(!(*cleanup&3)) wipe46(buf,32768);
#endif
#ifdef PASSIVE630
    if(!(*cleanup&19)) for(U k=0;k<32768;k++) ((volatile B*)buf)[k]=0;
#endif
    if(*cleanup&19) *cleanup|=4;
    else if(LocalFree(buf)) *cleanup|=8;
}
