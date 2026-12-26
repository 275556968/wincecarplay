// One self-description after the phone explicitly requests identification.
// No device-derived fields, auth, service startup, capability escalation or retry.
// Parameter structure checked against DiPlay's Iap2IdentificationClient.
#ifdef POWER57
#include "power57.h"
#endif
enum {
    ID_ACCEPT=1, ID_REJECT=2, ID_AUTH=3, ID_OTHER=4, ID_SKIP=5,
    ID_TIMEOUT=6, ID_LINK=7, ID_ORDER=8, ID_FORMAT=9, ID_STOP=10,
    ID_IO=11, ID_AGAIN=12, ID_AVAIL=13, ID_POWER=14, ID_MAX=2048, ID_WAIT=3000
};
static int field51(B *p,U *at,U tag,const void *src,U n) {
    if(*at>500 || n>500-*at) return 0;
    put16link(p+*at,4+n); put16link(p+*at+2,tag);
    if(n) memcpy(p+*at+4,src,n);
    *at+=4+n;
    return 1;
}
static U describe51(B *p,U peer,const B *sent,U sentLen) {
    // The sender and receiver lists both depend on the build profile.
    static const B inbound[]={
#ifdef POWER57
        0xae,1, // PowerUpdate
#elif defined(CAPS56)
        0x1d,0, 0x1d,2, 0x1d,3, // start, accepted, rejected
#endif
        0x43,0, 0xaa,0, 0xaa,2, 0xaa,4, 0xaa,5
    };
    // "DEVELOPMENT" is the same constant for every build, not a serial.
    U at=15;
#ifdef DESC52
    // Vehicle-powered host. No advanced power feature advertised and
    // no accessory current requested from the phone. No power controls.
    static const B none[]={0,0};
#endif
#define TXT51(key,literal) field51(p,&at,key,literal,sizeof(literal))
    if(!TXT51(0,"CEProbe") || !TXT51(1,"WinCE-USB") ||
       !TXT51(2,"CEProbe Project") || !TXT51(3,"DEVELOPMENT") ||
#ifdef V1AUTH59
       !TXT51(4,"5.9") ||
#elif defined(POWER57)
       !TXT51(4,"5.7") ||
#elif defined(CAPS56)
       !TXT51(4,"5.6") ||
#elif defined(MFI55)
       !TXT51(4,"5.5") ||
#elif defined(POST54)
       !TXT51(4,"5.4") ||
#elif defined(INIT53)
       !TXT51(4,"5.3") ||
#elif defined(DESC52)
       !TXT51(4,"5.2") ||
#else
       !TXT51(4,"5.1") ||
#endif
       !TXT51(5,"ARM") ||
       !field51(p,&at,6,sent,sentLen) || !field51(p,&at,7,inbound,sizeof(inbound)) ||
#ifdef DESC52
       !field51(p,&at,8,none,1) || !field51(p,&at,9,none,2) ||
#endif
       !TXT51(12,"zh") || !TXT51(13,"zh")) return 0;
    U group=at;
    B zero[2]={0};
#ifdef NEXT615
    B three[1]={3};
#endif
    if(!field51(p,&at,16,0,0) || !field51(p,&at,0,zero,2) ||
       !TXT51(1,"USBHostTransport") || !field51(p,&at,2,0,0)
#ifdef NEXT615
       || !field51(p,&at,3,three,1) || !field51(p,&at,4,0,0)
#endif
       ) return 0;
#undef TXT51
    put16link(p+group,at-group);
    put16link(p+9,0x4040); put16link(p+11,at-9); put16link(p+13,0x1d01);
    header49(p,at+1,0x40,peer);
    p[5]=(B)(SYN49_SEQ+1); p[7]=10; p[8]=check49(p,8);
    p[at]=check49(p+9,at-9);
    return at+1;
}
// Keep only the presence of rejected parameter numbers, never values.
static U verdict51(LinkState *s,const B *p,U size) {
    U type=get16link(p+4);
    if(type==0x1d02) return size==6?ID_ACCEPT:ID_FORMAT;
    if(type==0x1d00) return ID_AGAIN;
    if(type==0x4300) return ID_AVAIL;
    if(type==0xaa00 || type==0xaa02) return ID_AUTH;
#ifdef POWER57
    if(type==0xae01) return power57_update(p,size)?ID_POWER:ID_FORMAT;
#endif
    if(type!=0x1d03) return ID_OTHER;
    U mask=0,other=0,caps=0;
    for(U i=6;i<size;) {
        if(size-i<4) return ID_FORMAT;
        U n=get16link(p+i),tag=get16link(p+i+2);
        if(n<4 || n>size-i) return ID_FORMAT;
#ifdef CAPS56
        if((tag==6 || tag==7) && (n&1)) return ID_FORMAT;
        if(tag==6) {
            for(U k=i+4;k<i+n;k+=2) {
                U code=get16link(p+k);
#ifdef POWER57
                s->idSentReject |= code==0xae00?1:code==0xae02?2:4;
#else
                s->idSentReject |= code==0x1d01?1:code==0x1d05?2:4;
#endif
            }
        }
#endif
        if(tag==7 && !(n&1)) {
            for(U k=i+4;k<i+n;k+=2) {
                U code=get16link(p+k);
#if defined(CAPS56) && !defined(POWER57)
                if(code==0x1d00) caps|=8;
                if(code==0x1d02) caps|=16;
                if(code==0x1d03) caps|=32;
#endif
                if(code==0x4300) caps|=1;
                else if(code==0xaa00 || code==0xaa02) caps|=2;
                else if(code==0xaa04 || code==0xaa05) caps|=4;
#ifdef POWER57
                else if(code==0xae01) caps|=8;
                else caps|=16;
#endif
            }
        }
        if(tag<31) mask|=1u<<tag;
        else other++;
        i+=n;
    }
    s->idMask=mask; s->idOther=other; s->idRejectCaps=caps;
    return ID_REJECT;
}
// An accepted identification is independent of any later event.
// follow: 1 auth request, 2 availability notice, 3 auth status, 4 other,
// 5 incomplete within the budget, 6 invalid or unsupported follow-up,
// 7 structurally valid battery-level update (5.7 only).
static U follow51(const B *p,U n) {
    if(n<6) return 0;
    U size=get16link(p+2);
    if(get16link(p)!=0x4040 || size<6 || size>ID_MAX-6) return 6;
    if(size>n) return 0;
    U type=get16link(p+4);
    if(type==0xaa00 || type==0xaa02) return 1;
    if(type==0x4300) return 2;
    if(type==0xaa04 || type==0xaa05) return 3;
#ifdef POWER57
    if(type==0xae01) return power57_update(p,size)?7:6;
#endif
    return 4;
}
#ifdef CAPS56
// Abort only a single, well-framed rejection. A successful send is local
// evidence only. Preserve the phone verdict even if the TLS write fails.
static void cancel56(Pair46Work *v,U peer,U exact) {
    LinkState *s=v->mux.s;
    s->idCancel=3;
    U state=br_ssl_engine_current_state(&v->c.eng);
    if(!exact || stopped16(s) || (state&(BR_SSL_RECVAPP|BR_SSL_CLOSED))) return;
    B frame[16];
    header49(frame,sizeof(frame),0x40,peer);
    frame[5]=(B)(SYN49_SEQ+2);
    frame[7]=10;
    frame[8]=check49(frame,8);
    put16link(frame+9,0x4040);
    put16link(frame+11,6);
    put16link(frame+13,0x1d05);
    frame[15]=check49(frame+9,6);
    s->idCancelIO=tls46_send_all(v,frame,sizeof(frame));
    s->idCancel=s->idCancelIO?2:1;
}
#endif
static U identify51(Pair46Work *v) {
    LinkState *s=v->mux.s;
    // Fail closed on a parameterized, concatenated or ambiguous first request.
    if(s->cmLen!=6 || s->cmBytes!=6 || !s->cmFrames || s->cmFrames>4 ||
       (br_ssl_engine_current_state(&v->c.eng)&BR_SSL_RECVAPP)) return ID_SKIP;
    U peer=(B)(v->body[(s->synMarker?sizeof(marker49):0)+5]+s->cmFrames);
    B *p=v->body,*msg=p+SYN49_MAX;
    _Static_assert(SYN49_MAX+ID_MAX<=P46_BODY_MAX,"ID reply workspace");
#ifdef POWER57
    s->idPowerCheck=power57_check()?1:2;
    if(s->idPowerCheck!=1) return ID_SKIP;
    static const B powerStatus[]={0xae,0, 0xae,2};
    const B *sent=powerStatus;
    U sentLen=sizeof(powerStatus);
#elif defined(CAPS56)
    static const B infoAndCancel[]={0x1d,1, 0x1d,5};
    const B *sent=infoAndCancel;
    U sentLen=sizeof(infoAndCancel);
#elif defined(MFI55)
    static const B authSent[]={0xaa,0x01,0xaa,0x03};
    const B *sent=v->authReady?authSent:0;
    U sentLen=v->authReady?sizeof(authSent):0;
#else
    const B *sent=0;
    U sentLen=0;
#endif
    U tx=describe51(p,peer,sent,sentLen);
    if(!tx || tx>s->synLimit || stopped16(s)) return stopped16(s)?ID_STOP:ID_SKIP;
    s->idIO=tls46_send_all(v,p,tx);
    if(s->idIO) return s->idIO==9?ID_STOP:ID_IO;
    s->idTx=tx; s->idSent=1;
    U start=GetTickCount(),have=0,need=9,total=0,accepted=0;
    while(s->idFrames<4 && s->idAcks+s->idFrames<8) {
        if(stopped16(s)) return ID_STOP;
        if(GetTickCount()-start>=ID_WAIT) return accepted?ID_ACCEPT:ID_TIMEOUT;
        U st=br_ssl_engine_current_state(&v->c.eng);
        if(!(st&BR_SSL_RECVAPP)) {
            if(st&BR_SSL_CLOSED) return ID_IO;
            U rc=tls46_pump(v,start,ID_WAIT);
            if(!rc || rc==1) continue;
            s->idIO=rc;
            if(accepted && rc==3) return ID_ACCEPT;
            return rc==9?ID_STOP:rc==3?ID_TIMEOUT:ID_IO;
        }
        size_t n=0;
        B *src=br_ssl_engine_recvapp_buf(&v->c.eng,&n);
        if(!src || !n) return ID_IO;
        U take=need-have;
        if(n<take) take=(U)n;
        memcpy(p+have,src,take);
        have+=take;
        br_ssl_engine_recvapp_ack(&v->c.eng,take);
        if(have!=need) continue;
        if(need==9) {
            if(p[0]!=255 || p[1]!=0x5a || check49(p,9)) return ID_LINK;
            need=get16link(p+2);
            if(need<9 || need==10 || need>SYN49_MAX || (p[4]&16)) return ID_LINK;
            if(need>9) continue;
        }
        if(need>9 && check49(p+9,need-9)) return ID_LINK;
        if(p[4]!=0x40 || p[6]!=SYN49_SEQ+1) return ID_ORDER;
        if(need==9) {
            if(p[7]) return ID_ORDER;
            s->idAcks++;
        } else {
            if(p[7]!=10 || p[5]!=(B)(peer+1)) return ID_ORDER;
            peer=p[5];
            s->idFrames++;
            U len=need-10;
            if(len>ID_MAX-total) return ID_FORMAT;
            memcpy(msg+total,p+9,len);
            total+=len; s->idRx=total;
            if(total>=6) {
                U length=get16link(msg+2);
                if(get16link(msg)!=0x4040 || length<6 || length>ID_MAX) return ID_FORMAT;
                s->idLen=length;
                if(total>=length) {
                    if(!accepted) {
                        U result=verdict51(s,msg,length);
#ifdef CAPS56
                        if(result==ID_REJECT) cancel56(v,peer,total==length);
#endif
                        if(result!=ID_ACCEPT) return result;
                        accepted=1;
                        s->idFollow=5;
                    }
                    U follow=follow51(msg+length,total-length);
                    if(follow) {
#ifdef MFI55
                        if(follow==1) {
                            U extra=total-length;
                            if(extra>sizeof(v->authPend)) return ID_FORMAT;
                            memcpy(v->authPend,msg+length,extra);
                            v->authPendLen=extra;
                            v->authPeer=peer;
                            v->authTxSeq=(B)(SYN49_SEQ+1);
                            v->authRxSeq=(B)(peer+1);
                        }
#endif
                        s->idFollow=follow; return ID_ACCEPT;
                    }
                }
            }
        }
        have=0; need=9;
    }
    return accepted?ID_ACCEPT:ID_FORMAT;
}
