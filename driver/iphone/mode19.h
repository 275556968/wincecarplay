// 1.9 is read-only. Only SWITCH20 allows one optional transition on the first attach.
typedef struct {
    UsbFns prefix;
    U (*vendor)(U,void*,void*,U,const B*,B*,U);
#ifdef RX22
    U (*getAlt)(U,void*,void*,U,B,B*);
    U (*setAlt)(U,void*,void*,U,B,B);
#else
    U gap15[2];
#endif
    U (*descriptor)(U,void*,void*,U,B,B,W,W,B*);
#ifdef RX22
    U gap18[5]; U (*open)(U,const B*); U gap24[2]; U (*close)(U);
    U gap27[2]; U (*bulk)(U,void*,void*,U,U,B*,U);
#ifdef NEXT646
    U (*intr)(U,void*,void*,U,U,B*,U); U gap31;
#else
    U gap30[2];
#endif
#else
    U gap18[14];
#endif
    U (*complete)(U); U (*status)(U,U*,U*); U gap34;
    U (*abort)(U,U); U (*release)(U);
} Host19;
_Static_assert(offsetof(Host19,vendor)==56 && offsetof(Host19,descriptor)==68 &&
               offsetof(Host19,complete)==128 && offsetof(Host19,status)==132 &&
               offsetof(Host19,abort)==140 && offsetof(Host19,release)==144,"CE USB table");
#ifdef NEXT646
_Static_assert(offsetof(Host19,intr)==120,"CE interrupt table");
#endif
extern U GetLastError(void),GetTickCount(void);
extern void Sleep(U);
extern void *LocalAlloc(U,U),*LocalFree(void*);
static int stop19(const Snapshot *s) { return s->gate!=OPEN12 || s->mode.stop; }
static U get19(const Host19 *f,U device,Snapshot *s,B *buf,U op,U index,U len,U *cleanup) {
    Mode19 *m=&s->mode;
    m->op=op; m->index=index; m->count=0;
    if(stop19(s)) return 9;
    U t=0;
    for(U j=0;j<len;j++) buf[j]=0;
#ifdef SWITCH20
#ifdef NTB21
    if(op==5) {
        B *request=buf+1024;
        request[0]=0xa1; request[1]=0x80; request[2]=request[3]=0;
        request[4]=(B)index; request[5]=0; request[6]=28; request[7]=0;
        t=f->vendor(device,0,0,0x180,request,buf,0);
    } else
#endif
    if(op==4) {
        // SET_MODE is a vendor IN request with a one-byte status response.
        B *request=buf+1024;
        request[0]=0xc0; request[1]=0x52; request[2]=request[3]=0;
        request[4]=4; request[5]=0; request[6]=1; request[7]=0;
        buf[0]=0xff;
        t=f->vendor(device,0,0,0x180,request,buf,0);
    } else
#endif
    if(op==3) {
        // Stable aligned setup packet stays live until the transfer is retired.
        B *request=buf+1024;
        request[0]=0xc0; request[1]=0x45; request[6]=4;
        t=f->vendor(device,0,0,0x180,request,buf,0);
    } else {
        t=f->descriptor(device,0,0,0x180,2,(B)index,0,(W)len,buf);
    }
    if(!t) { m->os=GetLastError(); return 5; }
    U begin=GetTickCount(),rc=0,count=0,error=0;
    for(U tick=0;!f->complete(t);tick++) {
        if(stop19(s) || tick>=200 || GetTickCount()-begin>=1000) {
            rc=stop19(s)?9:6;
            if(!f->abort(t,0)) *cleanup|=1;
            break;
        }
        Sleep(5);
    }
    if(!rc) {
        if(!f->status(t,&count,&error)) { m->os=GetLastError(); rc=7; }
        else {
            m->count=count; m->usb=error;
            if(error) rc=7;
            else if(count!=len) rc=8;
        }
    }
    if(!f->release(t)) { *cleanup|=2; if(!rc) rc=11; }
    return rc;
}
// Features are descriptor signatures, not claims that drivers are available.
static U scan19(const B *buf,U len,Config19 *out) {
    U mask=0,features=0,ep=0,left=0,active=0,kind=0;
    for(U pos=9;pos<len;) {
        const B *p=buf+pos;
        if(len-pos<2 || p[0]<2 || p[0]>len-pos) return 0;
        if(p[1]==4) {
            if(left || p[0]!=9 || p[2]>=buf[4] || p[4]>15) return 0;
            U bit=1u<<p[2];
            if(!p[3]) {
                if(mask&bit) return 0;
                mask|=bit;
            } else if(!(mask&bit)) return 0;
            active=1; left=p[4]; ep=0; kind=0;
            if(p[5]==255 && p[6]==254 && p[7]==2 && !p[3]) kind=1;
            if(p[5]==2 && p[6]==13 && p[7]==0 && !p[3]) features|=2;
            if(p[5]==10 && !p[6] && (p[7]==0 || p[7]==1)) kind=4;
            if(p[5]==255 && p[6]==253 && p[7]==1) kind=8;
        } else if(p[1]==5) {
            if(!active || !left || p[0]<7 || !(p[2]&15) || (p[2]&0x70)) return 0;
            left--;
            if((p[3]&3)==2 && (p[4] || p[5])) ep|=p[2]&128?1:2;
            if(ep==3) features|=kind;
        } else if(p[1]==2 || p[1]==1) return 0;
        pos+=p[0];
    }
    if(left || mask!=(1u<<buf[4])-1) return 0;
    out->length=len; out->interfaces=buf[4]; out->features=features; out->value=buf[5];
    return 1;
}
#ifdef SWITCH20
#include "switch20.h"
#ifdef NTB21
#include "ncm21.h"
#ifdef RX22
#include "rx22.h"
#endif
#endif
#endif
static U inspect19(U h,const UsbFns *api,const Device *dev,const Config *cfg,Snapshot *s
#ifdef SWITCH20
    ,Session20 *session
#endif
) {
    Mode19 *m=&s->mode;
    U n=dev->desc[17];
    if(!n || n>8 || cfg->bytes!=32 || dev->desc[4]) return 2;
    const Host19 *f=(const Host19*)api;
    if(api->bytes!=172 || !f->descriptor || !f->vendor || !f->complete ||
       !f->status || !f->abort || !f->release) return 3;
    B *buf=LocalAlloc(0x40,1032);
    if(!buf) { m->os=GetLastError(); return 4; }
    U rc=0,cleanup=0,seen=0,begin=GetTickCount();
    B values[8];
#ifdef NTB21
    B controls[2]={0,0};
    U targets=0;
#ifdef RX22
#ifdef COMBO28
    B endpoints[4][8];
#elif defined(ND25) || defined(NET634)
    B endpoints[3][8];
#else
    B endpoints[2][8];
#endif
    U eligible=0,rxCleanup=0;
#endif
#endif
#ifdef SWITCH20
#ifdef NEXT688
    U matches=(s==&session->first && n==4 && cfg->desc[5]>=1 && cfg->desc[5]<=4);
#else
    U matches=(s==&session->first && n==4 && cfg->desc[5]==3);
#endif
#endif
    for(U i=0;i<n;i++) {
        s->step=5;
        if(GetTickCount()-begin>=3500) { rc=6; break; }
        rc=get19(f,h,s,buf,1,i,9,&cleanup);
        if(rc) break;
        U len=buf[2]|(buf[3]<<8);
        if(buf[0]!=9 || buf[1]!=2 || !buf[5] || !buf[4] || buf[4]>16 ||
           !(buf[7]&128) || len<9u+9u*buf[4] || len>1024) { rc=10; break; }
        for(U j=0;j<i;j++) if(values[j]==buf[5]) rc=10;
        values[i]=buf[5];
        if(buf[5]==cfg->desc[5]) {
            for(U j=0;j<9;j++) if(buf[j]!=cfg->desc[j]) rc=10;
            seen=1;
        }
        if(rc) break;
        B head[9];
        for(U j=0;j<9;j++) head[j]=buf[j];
        s->step=6;
        rc=get19(f,h,s,buf,2,i,len,&cleanup);
        if(rc) break;
        for(U j=0;j<9;j++) if(head[j]!=buf[j]) rc=10;
#ifdef SWITCH20
        Config19 row;
        if(rc || !scan19(buf,len,&row)) { rc=10; break; }
        if(!profile20(i,&row)) matches=0;
        m->rows[i]=row;
        if(row.features&2) network20(buf,len,session->network+i);
#ifdef NTB21
#ifdef NEXT688
        if((s==&session->after || s==&session->first) && (buf[5]==5 || buf[5]==6)) {
#else
        if(s==&session->after && (buf[5]==5 || buf[5]==6)) {
#endif
            B ids[2]={0,0};
            U found=map21(buf,len,&session->detail[buf[5]-5],ids);
#ifdef NEXT644
            if(n==6 && cfg->desc[5]==6 && buf[5]==6 && len==264 && buf[4]==7 &&
               row.features==15 && found && found<=2) {
                controls[0]=ids[0]; controls[1]=ids[1]; targets=found;
#ifdef RX22
                eligible=found==2 && ids[0]==3 && ids[1]==5 && profile22(buf,len,endpoints);
#endif
            }
#else
            if(n==6 && cfg->desc[5]==5 && buf[5]==5 && len==209 && buf[4]==6 &&
               row.features==7 && found && found<=2) {
                controls[0]=ids[0]; controls[1]=ids[1]; targets=found;
#ifdef RX22
                eligible=found==2 && ids[0]==2 && ids[1]==4 && profile22(buf,len,endpoints);
#endif
            }
#endif
        }
#endif
#else
        if(rc || !scan19(buf,len,m->rows+i)) { rc=10; break; }
#endif
    }
    if(!rc && !seen) rc=10;
    if(!rc && GetTickCount()-begin>=3500) rc=6;
    if(!rc) {
        s->step=7;
        rc=get19(f,h,s,buf,3,0,4,&cleanup);
        if(!rc) for(U j=0;j<4;j++) m->reply[j]=buf[j];
#ifdef SWITCH20
#ifdef NTB21
        if(!rc && targets && GetTickCount()-begin<3500) {
#ifdef RX22
            U modeOK=(buf[0]==6 && buf[1]==4 && buf[2]==3 && buf[3]==4)
#if defined(POST54) || defined(PASSIVE630)
                || (buf[0]==6 && buf[1]==3 && buf[2]==3 && buf[3]==0)
#endif
                ;
            U both=ntb21(f,h,s,buf,&cleanup,session,controls,targets);
#ifdef NEXT688
            U direct688 = (s==&session->first && n==6 && cfg->desc[5]==6 && eligible);
            if(direct688) session->directCfg6_688 = 1u;
            eligible=eligible && (direct688 || (s==&session->after && session->attempted && session->prefStage==2));
#elif defined(CONTROL39) || defined(PASSIVE630)
            eligible=eligible && s==&session->after && session->attempted && session->prefStage==2;
#endif
            if(both && eligible && modeOK && !cleanup && !stop19(s) && GetTickCount()-begin<3500)
                receive22(f,h,s,session,endpoints,&rxCleanup);
#else
            ntb21(f,h,s,buf,&cleanup,session,controls,targets);
#endif
        }
#endif
        // The four locally checked configurations must also match profile20.
        // Accept only the two initial replies seen on this vehicle. No change
        // to the post-switch checks or the single-request limit.
        if(!rc && matches && ((buf[0]==4 && buf[1]==4 && buf[2]==3 && buf[3]==4)
#if defined(INIT53) || defined(PASSIVE630)
            || (buf[0]==3 && buf[1]==3 && buf[2]==3 && buf[3]==0)
#endif
           ) &&
           !stop19(s) && GetTickCount()-begin<3500
#ifdef NTB21
           && prepare21(session,s)
#endif
        ) {
            // Arm the read-only slot before submission. A disconnect can occur
            // even before the transfer status becomes visible to CE.
            s->step=9;
            session->attempted=1;
            session->after.gate=OPEN12;
            U result=get19(f,h,s,buf,4,0,1,&cleanup);
            session->code=result?result:1;
            session->count=m->count; session->usb=m->usb; session->os=m->os;
            session->reply=result?256:buf[0];
            m->op=3; m->count=4; m->usb=0; m->os=0;
            // The original device handle must never be used again here.
        }
#endif
    }
    // Retain rather than reuse/free memory if cancellation or retirement failed.
    if(cleanup) cleanup|=4;
    else if(LocalFree(buf)) cleanup|=8;
#ifdef RX22
    // Control and data transfers use separate allocations. A late bulk
    // transfer cannot keep the completed descriptor buffer in use.
    cleanup|=rxCleanup;
#endif
    m->cleanup=cleanup;
    s->step=8;
    return rc?rc:1;
}
