// 6.0: after v1 MFi authentication, handle the post-auth control exchange.
// The v1 phone requests the certificate before identification; after AA05 we
// either answer a StartIdentification or send IdentificationInformation
// proactively when no start request arrives, then classify the verdict and
// the first following message. No CarPlay start or subscription is sent yet.
#pragma once

#ifdef NEXT637
#include "airplay_key637.h"
#endif

enum {
    P60_MSG=1, P60_TIMEOUT=2, P60_FORMAT=3, P60_IO=4, P60_STOP=5
};

#ifdef NEXT62
static void post62_availability(Pair46Work *v,U total) {
    LinkState *s=v->mux.s;
    s->pair.availWired=2;
    s->pair.availIdLen=0;
    if(total<6) { s->pair.availWired=3; return; }
    for(U at=6;at+4<=total;) {
        U n=get16link(v->authMsg+at),tag=get16link(v->authMsg+at+2);
        if(n<4 || n>total-at) { s->pair.availWired=3; return; }
        if(tag==0) {
            U end=at+n,p=at+4,state=2,idLen=0;
            while(p+4<=end) {
                U sn=get16link(v->authMsg+p),st=get16link(v->authMsg+p+2);
                if(sn<4 || sn>end-p) { s->pair.availWired=3; return; }
                if(st==0 && sn>=5) {
                    state=v->authMsg[p+4]<=1?v->authMsg[p+4]:3;
                } else if(st==1) {
                    U l=sn-4,q=0;
                    while(q<l && v->authMsg[p+4+q]) q++;
                    idLen=q;
                }
                p+=sn;
            }
            s->pair.availWired=state;
            s->pair.availIdLen=idLen;
            return;
        }
        at+=n;
    }
}
#endif

#ifdef NEXT61
static void post60_reject(Pair46Work *v,U total) {
    LinkState *s=v->mux.s;
    U mask=0,other=0,at=6;
    while(at+4<=total) {
        U n=get16link(v->authMsg+at),tag=get16link(v->authMsg+at+2);
        if(n<4 || n>total-at) break;
        if(tag<31) mask|=1u<<tag; else other++;
        at+=n;
    }
    s->pair.postRejectMask=mask;
    s->pair.postRejectOther=other;
}
#endif

static U post60_read_msg(Pair46Work *v,U start,U wait,U *kind,U *len) {
    LinkState *s=v->mux.s;
    for(;;) {
        if(v->authMsgLen>=6) {
            U total=get16link(v->authMsg+2);
            if(get16link(v->authMsg)!=0x4040 || total<6 || total>AUTH55_MSG_MAX) return P60_FORMAT;
            if(v->authMsgLen>=total) {
                *kind=get16link(v->authMsg+4);
                *len=total;
#ifdef NEXT61
                if(*kind==0x1d03) post60_reject(v,total);
#endif
#ifdef NEXT62
                if(*kind==0x4300) post62_availability(v,total);
#endif
                U left=v->authMsgLen-total;
                if(left) memmove(v->authMsg,v->authMsg+total,left);
                v->authMsgLen=left;
                return P60_MSG;
            }
        }
        if(stopped16(s)) return P60_STOP;
        if(GetTickCount()-start>=wait) return P60_TIMEOUT;
        U st=br_ssl_engine_current_state(&v->c.eng);
        if(!(st&BR_SSL_RECVAPP)) {
            if(st&BR_SSL_CLOSED) return P60_IO;
            U rc=tls46_pump(v,start,wait);
            if(!rc || rc==1) continue;
            if(rc==3) return P60_TIMEOUT;
            if(rc!=9) s->pair.postIO=rc;
            return rc==9?P60_STOP:P60_IO;
        }
        size_t n=0;
        B *src=br_ssl_engine_recvapp_buf(&v->c.eng,&n);
        if(!src || !n) return P60_IO;
        U need=v->authLinkNeed?v->authLinkNeed:9;
        U take=need-v->authLinkLen;
        if(n<take) take=(U)n;
        memcpy(v->authLink+v->authLinkLen,src,take);
        v->authLinkLen+=take;
        br_ssl_engine_recvapp_ack(&v->c.eng,take);
        if(v->authLinkLen<need) continue;
        if(!v->authLinkNeed) {
            if(v->authLink[0]!=0xff || v->authLink[1]!=0x5a || check49(v->authLink,9)) return P60_FORMAT;
            U target=get16link(v->authLink+2);
            if(target<9 || target>AUTH55_LINK_MAX || (v->authLink[4]&0x10)) return P60_FORMAT;
            if(target==9) {
                if(v->authLink[4]!=0x40) return P60_FORMAT;
                v->authLinkLen=0;
                continue;
            }
            v->authLinkNeed=target;
            continue;
        }
        if(check49(v->authLink+9,v->authLinkNeed-9)) return P60_FORMAT;
        U flags=v->authLink[4];
        if(flags!=0x40 || v->authLink[7]!=10) return P60_FORMAT;
        if(v->authLink[5]!=v->authRxSeq) return P60_FORMAT;
        v->authPeer=v->authLink[5];
        v->authRxSeq=(B)(v->authRxSeq+1);
        U payLen=v->authLinkNeed-10;
        if(v->authMsgLen+payLen>AUTH55_MSG_MAX) return P60_FORMAT;
        if(payLen) memcpy(v->authMsg+v->authMsgLen,v->authLink+9,payLen);
        v->authMsgLen+=payLen;
        v->authLinkLen=0;
        v->authLinkNeed=0;
    }
}

static U post60_send_csm(Pair46Work *v,U kind,const B *body,U bodyLen) {
    if(bodyLen>sizeof(v->body)-20) return 4;
    B *f=v->body,*m=f+9;
    put16link(m,0x4040);
    put16link(m+2,6+bodyLen);
    put16link(m+4,kind);
    if(bodyLen) memcpy(m+6,body,bodyLen);
    U mlen=6+bodyLen;
    m[mlen]=check49(m,mlen);
    U flen=9+mlen+1;
    v->authTxSeq=(B)(v->authTxSeq+1);
    header49(f,flen,0x40,v->authPeer);
    f[5]=v->authTxSeq; f[7]=10; f[8]=check49(f,8);
    U rc=tls46_send_all(v,f,flen);
    if(rc) v->mux.s->pair.postIO=rc;
    return rc;
}

static U post60_field(B *p,U *at,U cap,U tag,const void *src,U n) {
    if(*at>cap || cap-*at<4 || n>cap-*at-4) return 0;
    put16link(p+*at,4+n); put16link(p+*at+2,tag);
    if(n) memcpy(p+*at+4,src,n);
    *at+=4+n;
    return 1;
}

#if defined(NEXT618) && !defined(NEXT637)
// The mode selects only the advertised USBHostTransport interface.
// Zero is not an experimental arm: never send an implicit default.
static B post618_uif(U mode) {
#if defined(NEXT620) && !defined(NEXT621)
    return (mode==1 || mode==2)?3:0;
#elif defined(NEXT619)
    return mode==1?3:0;
#else
    return mode==1?3:mode==2?5:0;
#endif
}
#endif

static U post60_build_ident(B *p,U cap,B uif) {
#ifdef NEXT61
    // Match DiPlay's wired identificationInformation() defaults: complete
    // message lists, power fields, EA protocol group and USBHostTransport.
    static const B sent[]={
        0xaa,0x01, 0xaa,0x03, 0x50,0x00, 0x50,0x02, 0x52,0x00, 0x52,0x03,
        0xae,0x00, 0xae,0x02, 0x41,0x57, 0x41,0x59, 0x41,0x54, 0x41,0x56,
        0xae,0x03, 0x43,0x01};
    static const B inbound[]={
        0xaa,0x00, 0xaa,0x02, 0xaa,0x04, 0xaa,0x05, 0xea,0x00, 0xea,0x01,
        0x50,0x01, 0x52,0x01, 0x52,0x02, 0x52,0x04, 0xae,0x01, 0x41,0x58,
        0x41,0x55, 0x43,0x00};
    static const B f8[]={2};
    static const B f9[]={0,20};
    static const B ea0[]={1},ea2[]={0};
    static const B none[]={0,0};
#else
    static const B sent[]={0xaa,1, 0xaa,3};
    static const B inbound[]={0x43,0, 0xaa,0, 0xaa,2, 0xaa,4, 0xaa,5};
    static const B none[]={0,0};
#endif
    U at=0;
#define P60_TEXT(tag,text) post60_field(p,&at,cap,tag,text,sizeof(text))
#ifdef NEXT61
    if(!P60_TEXT(0,"CEProbe") || !P60_TEXT(1,"WinCE-USB") ||
       !P60_TEXT(2,"CEProbe Project") || !P60_TEXT(3,"DEVELOPMENT") ||
       !P60_TEXT(4,"6.1") || !P60_TEXT(5,"ARM") ||
       !post60_field(p,&at,cap,6,sent,sizeof(sent)) ||
       !post60_field(p,&at,cap,7,inbound,sizeof(inbound)) ||
       !post60_field(p,&at,cap,8,f8,sizeof(f8)) ||
       !post60_field(p,&at,cap,9,f9,sizeof(f9))) return 0;
#else
    if(!P60_TEXT(0,"CEProbe") || !P60_TEXT(1,"WinCE-USB") ||
       !P60_TEXT(2,"CEProbe Project") || !P60_TEXT(3,"DEVELOPMENT") ||
       !P60_TEXT(4,"6.0") || !P60_TEXT(5,"ARM") ||
       !post60_field(p,&at,cap,6,sent,sizeof(sent)) ||
       !post60_field(p,&at,cap,7,inbound,sizeof(inbound)) ||
       !post60_field(p,&at,cap,8,none,1) ||
       !post60_field(p,&at,cap,9,none,2)) return 0;
#endif
    if(!P60_TEXT(12,"zh") || !P60_TEXT(13,"zh")) return 0;
#ifdef NEXT61
    U eaGroup=at;
    if(!post60_field(p,&at,cap,10,0,0) ||
       !post60_field(p,&at,cap,0,ea0,sizeof(ea0)) ||
       !P60_TEXT(1,"com.shilapi.xcertplay") ||
       !post60_field(p,&at,cap,2,ea2,sizeof(ea2))) return 0;
    put16link(p+eaGroup,at-eaGroup);
#endif
    U group=at;
    if(!post60_field(p,&at,cap,16,0,0) ||
       !post60_field(p,&at,cap,0,none,2) ||
       !P60_TEXT(1,"USBHostTransport") ||
       !post60_field(p,&at,cap,2,0,0)) return 0;
#ifdef NEXT61
    if(!post60_field(p,&at,cap,3,&uif,sizeof(uif)) ||
       !post60_field(p,&at,cap,4,0,0)) return 0;
#endif
    put16link(p+group,at-group);
#ifdef NEXT643
    /* 6.43: align the wired RouteGuidance component with DiPlay/WinXPlay. */
    static const B rg0[]={0,42},rg2[]={0,64},rg6[]={0,8},rg7[]={0,64},rg8[]={0,8};
    U route=at;
    if(!post60_field(p,&at,cap,30,0,0) ||
       !post60_field(p,&at,cap,0,rg0,sizeof(rg0)) ||
       !P60_TEXT(1,"RouteGuidance") ||
       !post60_field(p,&at,cap,2,rg2,sizeof(rg2)) ||
       !post60_field(p,&at,cap,4,rg2,sizeof(rg2)) ||
       !post60_field(p,&at,cap,6,rg6,sizeof(rg6)) ||
       !post60_field(p,&at,cap,7,rg7,sizeof(rg7)) ||
       !post60_field(p,&at,cap,8,rg8,sizeof(rg8))) return 0;
    put16link(p+route,at-route);
#endif
#undef P60_TEXT
    return at;
}

#ifdef NEXT62
static int post62_voids(B *b,U *at,U cap,const U *ids,U n) {
    for(U i=0;i<n;i++) if(!post60_field(b,at,cap,ids[i],0,0)) return 0;
    return 1;
}

static U post62_send_power(Pair46Work *v) {
    static const B current[2]={0x09,0x60}; // DiPlay default 2400 mA
    static const B charging[1]={1};
    B body[32]; U at=0;
    if(!post60_field(body,&at,sizeof(body),0,current,2) ||
       !post60_field(body,&at,sizeof(body),1,charging,1)) return 4;
    return post60_send_csm(v,0xae03,body,at);
}

static U post62_send_subs(Pair46Work *v,U *error) {
    static const U np0[]={1,4,6,12,26}, np1[]={0,1,7};
    static const U pw[]={4,5,6};
    static const U cm[]={0,4,5}, call[]={0,1,2,3,4,11};
    B g0[32],g1[32],body[64]; U a=0,b=0,at=0,sent=0,rc=0;
    if(!post62_voids(g0,&a,sizeof(g0),np0,5) ||
       !post62_voids(g1,&b,sizeof(g1),np1,3)) return 0;
    at=0;
    if(!post60_field(body,&at,sizeof(body),0,g0,a) ||
       !post60_field(body,&at,sizeof(body),1,g1,b)) return 0;
    rc=post60_send_csm(v,0x5000,body,at);
    if(rc) { *error=rc; return 0; }
    sent++;
    at=0;
    static const B fortytwo[2]={0,42};
    if(!post60_field(body,&at,sizeof(body),0,fortytwo,2) ||
       !post60_field(body,&at,sizeof(body),1,0,0) ||
       !post60_field(body,&at,sizeof(body),2,0,0)) return 0;
    rc=post60_send_csm(v,0x5200,body,at);
    if(rc) { *error=rc; return sent; }
    sent++;
    at=0; if(!post62_voids(body,&at,sizeof(body),pw,3)) return sent;
    rc=post60_send_csm(v,0xae00,body,at);
    if(rc) { *error=rc; return sent; }
    sent++;
    at=0; if(!post62_voids(body,&at,sizeof(body),cm,3)) return sent;
    rc=post60_send_csm(v,0x4157,body,at);
    if(rc) { *error=rc; return sent; }
    sent++;
    at=0; if(!post62_voids(body,&at,sizeof(body),call,6)) return sent;
    rc=post60_send_csm(v,0x4154,body,at);
    if(rc) { *error=rc; return sent; }
    return sent+1;
}
#endif

#ifdef NEXT64
#ifdef NEXT616
static void post60_macstr(B *out,const B *m) {
    static const char hx[]="0123456789abcdef";
    for(U i=0;i<6;i++) {
        out[i*3]=(B)hx[m[i]>>4]; out[i*3+1]=(B)hx[m[i]&15];
        out[i*3+2]=(i<5)?':':0;
    }
}
#endif
#if defined(NEXT637) && !defined(NEXT647)
static U post637_ipv6str(B *out,const B *m) {
    static const char hx[]="0123456789abcdef";
    B e[8]; e[0]=m[0]^2; e[1]=m[1]; e[2]=m[2]; e[3]=0xff; e[4]=0xfe; e[5]=m[3]; e[6]=m[4]; e[7]=m[5];
    U at=0;
    out[at++]='f'; out[at++]='e'; out[at++]='8'; out[at++]='0'; out[at++]=':'; out[at++]=':';
    for(U g=0;g<4;g++) {
        U v=((U)e[g*2]<<8)|e[g*2+1];
        if(g) out[at++]=':';
        B tmp[4]; U n=0;
        if(!v) tmp[n++]='0';
        while(v) { tmp[n++]=(B)hx[v&15]; v>>=4; }
        while(n) out[at++]=tmp[--n];
    }
    out[at]=0;
    return at+1;
}
#endif
static U post64_start_session(Pair46Work *v,U *csmLen) {
    static const B port[4]={0,0,0x1b,0x58};
#ifdef NEXT647
    static const B ip6[]="fe80::2"; U iplen=sizeof(ip6);
    B dev[18]; post60_macstr(dev,ncmHostMac);
    const B *pub=airplay_pub637; U publen=sizeof(airplay_pub637);
#elif defined(NEXT637)
    B ip6[48]; U iplen=post637_ipv6str(ip6,ncmHostMac);
    B dev[18]; post60_macstr(dev,ncmHostMac);
    const B *pub=airplay_pub637; U publen=sizeof(airplay_pub637);
#elif defined(NEXT616)
    B dev[18]; post60_macstr(dev,ncmHostMac);
    static const B ip6[]="fe80::2"; U iplen=sizeof(ip6);
    static const B pub[]="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; U publen=sizeof(pub);
#else
    static const B ip6[]="fe80::2"; U iplen=sizeof(ip6);
    static const B dev[]="02:00:00:00:00:02";
    static const B pub[]="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; U publen=sizeof(pub);
#endif
#ifdef NEXT669
    static const B sv[]="320.17";
#elif defined(NEXT615)
    static const B sv[]="950.7.1";
#else
    static const B sv[]="3.3";
#endif
    B inner[32],body[200]; U a=0,at=0;
    if(!post60_field(inner,&a,sizeof(inner),0,ip6,iplen) ||
       !post60_field(body,&at,sizeof(body),0,inner,a) ||
       !post60_field(body,&at,sizeof(body),2,port,sizeof(port)) ||
       !post60_field(body,&at,sizeof(body),3,dev,sizeof(dev)) ||
       !post60_field(body,&at,sizeof(body),4,pub,publen) ||
       !post60_field(body,&at,sizeof(body),5,sv,sizeof(sv))) return 4;
    *csmLen=6+at;
    return post60_send_csm(v,0x4301,body,at);
}
#endif

#ifdef NEXT65
#include "ncm65.h"
#endif

#ifdef NEXT637
#include "host637.h"
#endif

static U post60(Pair46Work *v) {
    LinkState *s=v->mux.s;
    U start=GetTickCount(),kind=0,len=0;
#ifdef NEXT640
    memset(&s->timing640,0,sizeof s->timing640);
    s->timing640.origin=start;
#endif
    s->pair.postResult=0; s->pair.postStart=0;
    s->pair.postKind=0; s->pair.postLen=0;
    s->pair.postIdResult=0; s->pair.postIdKind=0; s->pair.postIdLen=0;
    s->pair.postAfterKind=0; s->pair.postAfterLen=0;
    s->pair.postMs=0; s->pair.postIO=0;
#ifdef NEXT61
    s->pair.postRejectMask=0; s->pair.postRejectOther=0;
#endif
#ifdef NEXT62
    s->pair.powerResult=0; s->pair.subSent=0; s->pair.subIO=0;
    s->pair.availWired=2; s->pair.availIdLen=0;
#endif
#ifdef NEXT63
    s->pair.postSeqCount=0; s->pair.postLastKind=0; s->pair.postLastLen=0;
#if defined(NEXT625) || defined(NEXT626)
    for(U i=0;i<16;i++) { s->pair.postSeqKind[i]=0; s->pair.postSeqLen[i]=0; }
#else
    for(U i=0;i<8;i++) { s->pair.postSeqKind[i]=0; s->pair.postSeqLen[i]=0; }
#endif
#endif
#ifdef NEXT64
    s->pair.startResult=0; s->pair.startLen=0; s->pair.startMs=0; s->pair.startIO=0;
    s->pair.startSeqCount=0;
    for(U i=0;i<4;i++) { s->pair.startSeqKind[i]=0; s->pair.startSeqLen[i]=0; }
#endif
#ifdef NEXT65
    s->pair.ncmOpen=0; s->pair.ncmBlocks=0; s->pair.ncmFrames=0; s->pair.ncmNs=0;
    s->pair.ncmNa=0; s->pair.ncmSyn=0; s->pair.ncmMs=0; s->pair.ncmErr=0;
#endif
#ifdef NEXT66
    s->pair.ncmMdns=0; s->pair.ncmMdnsQuery=0; s->pair.ncmMdnsReply=0;
    s->pair.ncmUdpOther=0; s->pair.ncmTcpOther=0; s->pair.ncmIcmpOther=0;
#endif
#ifdef NEXT67
    s->pair.ncmMdnsAirplay=0; s->pair.ncmMdnsRaop=0; s->pair.ncmMdnsOtherName=0;
    s->pair.ncmMdnsPtrQ=0; s->pair.ncmMdnsSrvQ=0; s->pair.ncmMdnsTxtQ=0;
    s->pair.ncmMdnsAaaaQ=0; s->pair.ncmMdnsOtherQ=0;
#endif
#ifdef NEXT68
    s->pair.ncmMdnsServices=0; s->pair.ncmMdnsCarplayCtrl=0;
    s->pair.ncmMdnsCompanion=0; s->pair.ncmMdnsNameLen=0; s->pair.ncmMdnsNameHash=0;
#endif
#ifdef NEXT69
    s->pair.ncmMdnsAnnounce=0;
#endif
#ifdef NEXT610
    s->pair.ncmPeer=0; s->pair.ncmProbeSent=0; s->pair.ncmPeerNa=0; s->pair.ncmEchoReply=0;
#endif
#ifdef NEXT612
    s->pair.ncmStartRetry=0;
#endif
#ifdef NEXT614
    s->pair.ncmTcpSynAck=0; s->pair.ncmTcpEstablished=0;
    s->pair.ncmRtspInfo=0; s->pair.ncmTcpData=0;
#endif
#ifdef NEXT616
    s->pair.ncmNextMethod=0; s->pair.ncmNextPath=0; s->pair.ncmNextLen=0;
#endif
#ifdef NEXT644
    B uif=3;
#elif defined(NEXT637)
    B uif=4;
#elif defined(NEXT618)
    s->pair.ncmUif=0;
    B uif=post618_uif(s->pair.ncmMode);
    if(!uif) { s->pair.postResult=4; return 0; }
#elif defined(NEXT616)
    B uif=3;
#else
    B uif=5;
#endif
    U first=post60_read_msg(v,start,1500,&kind,&len);
    if(first==P60_MSG) {
        s->pair.postKind=kind; s->pair.postLen=len;
        if(kind==0x1d00) {
            s->pair.postStart=1;
#ifdef NEXT640
            t640_mark(&s->timing640,T640_FIRSTMSG,&s->timing640.preFirstMs,GetTickCount());
#endif
        }
        else {
            s->pair.postResult=3;
            s->pair.postMs=GetTickCount()-start;
            return 0;
        }
    } else if(first==P60_TIMEOUT) {
        s->pair.postResult=2;
    } else {
        s->pair.postResult=first==P60_STOP?5:4;
        s->pair.postMs=GetTickCount()-start;
        return 0;
    }
    B params[480];
    U plen=post60_build_ident(params,sizeof(params),uif);
    if(!plen) { s->pair.postResult=4; return 0; }
    U rc=post60_send_csm(v,0x1d01,params,plen);
    if(rc) { s->pair.postResult=4; s->pair.postMs=GetTickCount()-start; return 0; }
#ifdef NEXT618
    // Keep the actual value sent even if the phone rejects identification.
    s->pair.ncmUif=uif;
#endif
    s->pair.postResult=s->pair.postStart?1:2;
    U idStart=GetTickCount();
    U second=post60_read_msg(v,idStart,3000,&kind,&len);
    s->pair.postIdKind=kind; s->pair.postIdLen=len;
    if(second==P60_MSG) {
        if(kind==0x1d02) {
            s->pair.postIdResult=1;
#ifdef NEXT640
            t640_mark(&s->timing640,T640_IDMSG,&s->timing640.preIdMs,GetTickCount());
#endif
        }
        else if(kind==0x1d03) s->pair.postIdResult=2;
        else s->pair.postIdResult=5;
    } else if(second==P60_TIMEOUT) s->pair.postIdResult=4;
    else s->pair.postIdResult=6;
    if(s->pair.postIdResult==1) {
#ifdef NEXT62
        U power=post62_send_power(v);
        if(!power) s->pair.powerResult=1;
        else { s->pair.powerResult=2; s->pair.subIO=power; }
        U subError=0;
        s->pair.subSent=post62_send_subs(v,&subError);
        if(subError && !s->pair.subIO) s->pair.subIO=subError;
#endif
#ifdef NEXT63
        U afterStart=GetTickCount();
#if defined(NEXT625) || defined(NEXT626)
        for(U i=0;i<16;i++) {
#else
        for(U i=0;i<8;i++) {
#endif
            U mkind=0,mlen=0;
            U rr=post60_read_msg(v,afterStart,3500,&mkind,&mlen);
            if(rr!=P60_MSG) {
                if(rr!=P60_TIMEOUT) s->pair.postIO=rr;
                break;
            }
            s->pair.postSeqKind[i]=mkind;
            s->pair.postSeqLen[i]=mlen;
#ifdef NEXT640
            s->timing640.preSeqMs[i]=GetTickCount()-s->timing640.origin;
#endif
            s->pair.postSeqCount=i+1;
            s->pair.postLastKind=mkind;
            s->pair.postLastLen=mlen;
            if(i==0) { s->pair.postAfterKind=mkind; s->pair.postAfterLen=mlen; }
            if(mkind==0x4300 && s->pair.availWired!=2) break;
        }
#endif
#ifdef NEXT64
#ifdef NEXT637
        if(s->pair.availWired==1 && s->pair.powerResult==1 && s->pair.subSent==5) {
            post637_run(v);
        }
#elif defined(NEXT615)
        if(s->pair.availWired==1 && s->pair.powerResult==1 && s->pair.subSent==5) {
            ncm65_probe(v);
            if(s->pair.startResult==1) {
                U traceStart=GetTickCount();
                for(U i=0;i<4;i++) {
                    U skind=0,slen=0;
                    U rr=post60_read_msg(v,traceStart,2500,&skind,&slen);
                    if(rr!=P60_MSG) {
                        if(rr!=P60_TIMEOUT) s->pair.startIO=rr;
                        break;
                    }
                    s->pair.startSeqKind[i]=skind;
                    s->pair.startSeqLen[i]=slen;
                    s->pair.startSeqCount=i+1;
                }
            }
        }
#else
        if(s->pair.availWired==1 && s->pair.powerResult==1 && s->pair.subSent==5) {
            U startStart=GetTickCount(),csmLen=0;
            U src=post64_start_session(v,&csmLen);
            if(!src) {
                s->pair.startResult=1;
                s->pair.startLen=csmLen;
#ifdef NEXT65
                ncm65_probe(v);
#endif
                U traceStart=GetTickCount();
                for(U i=0;i<4;i++) {
                    U skind=0,slen=0;
                    U rr=post60_read_msg(v,traceStart,2500,&skind,&slen);
                    if(rr!=P60_MSG) {
                        if(rr!=P60_TIMEOUT) s->pair.startIO=rr;
                        break;
                    }
                    s->pair.startSeqKind[i]=skind;
                    s->pair.startSeqLen[i]=slen;
                    s->pair.startSeqCount=i+1;
                }
            } else {
                s->pair.startResult=src==4?2:3;
                s->pair.startIO=src;
            }
            s->pair.startMs=GetTickCount()-startStart;
        }
#endif
#endif
#if !defined(NEXT63)
        U afterStart=GetTickCount();
        U third=post60_read_msg(v,afterStart,1500,&kind,&len);
        if(third==P60_MSG) {
            s->pair.postAfterKind=kind;
            s->pair.postAfterLen=len;
        } else if(third!=P60_TIMEOUT) {
            s->pair.postIO=third;
        }
#endif
    }
    s->pair.postMs=GetTickCount()-start;
    return 0;
}
