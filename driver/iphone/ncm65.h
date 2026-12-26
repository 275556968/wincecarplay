// Bounded NCM diagnostics during an iAP2 session. 6.14 adds TCP/RTSP;
// 6.17 compares the two profile22-validated paths in separate runs.
#pragma once

#ifdef NEXT615
#include "airplay_info_615.h"
#elif defined(NEXT614)
#include "airplay_info.h"
#endif

#ifdef NEXT615
#define NCM65_SRCVERS_TXT "srcvers=950.7.1"
#else
#define NCM65_SRCVERS_TXT "srcvers=3.3"
#endif

#ifdef NEXT626
#ifndef RN626_SLOTS
#define RN626_SLOTS 8
#endif
#endif
#ifdef NEXT627
#define NCM65_WINDOW_MS 30000u
#define NCM627_READY_FALLBACK_MS 2000u
#else
#define NCM65_WINDOW_MS 6000u
#endif
#ifdef NEXT621
typedef struct {
    B ip[16],mac[6],echo[12];
    U nsTick,echoTick,nsPending,echoPending;
} Round621;
#endif

typedef struct {
    U open,inPipe,outPipe,blocks,frames,ns,na,syn,ms,err,seq;
    U mdns,mdnsQuery,mdnsReply,udpOther,tcpOther,icmpOther;
    U mdnsAirplay,mdnsRaop,mdnsOtherName,mdnsPtrQ,mdnsSrvQ,mdnsTxtQ,mdnsAaaaQ,mdnsOtherQ;
    U mdnsServices,mdnsCarplayCtrl,mdnsCompanion,mdnsNameLen,mdnsNameHash;
    U mdnsAnnounce;
    U peerSeen,probeSent,peerNa,echoReply;
    U startRetry;
    B peer[16],peerMac[6];
#ifdef NEXT614
    U tcpSynAck,tcpEstablished,rtspInfo,tcpData;
    U tcpPort,tcpClientSeq,tcpServerSeq,tcpRespDone;
    B tcpReq[1024];
    U tcpReqLen;
#endif
#ifdef NEXT616
    U infoDone,nextMethod,nextPath,nextLen;
#endif
#ifdef NEXT617
    U startTick,inTry,outTry,inTimeout,outTimeout,outOk,firstOutMs,firstFrameMs;
    B tcpPeer[16];
    U sentSynAck,handshakeOk;
#endif
#ifdef NEXT621
    Round621 attempt[2];
    U nsOk,echoOk,naSeen,echoSeen,naMs,echoMs,peerIpChanges,peerMacChanges;
#ifdef NEXT623
    U obs[8];
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
    U rr[10];
#endif
#ifdef NEXT626
    U rn[24],rnLen[RN626_SLOTS],rnHash[RN626_SLOTS];
    U rnPtr[RN626_SLOTS],rnPtrZ[RN626_SLOTS],rnSrv[RN626_SLOTS],rnSrvZ[RN626_SLOTS];
    U rnMiss;
#endif
#ifdef NEXT627
    U linkReadyMs,firstStartMs,startCount,startTries,startTrigger,readySeen;
    U firstNsMs,firstPeerNaMs,synAny,firstSynMs,firstSynPort,firstDataMs,firstInfoMs;
    U muxMsgCount,muxMsgOverflow,muxKind[16],muxLen[16];
#endif
#ifdef NEXT628
    U linkOpenSeen,linkOpenTick,againDone,nextProbeOut,startAgainMs,firstSynLocal;
    U ipv4,arp,rs,ra,mld,dhcp6;
#endif
#endif
#endif
} Ncm65;

#ifdef NEXT617
// Use a non-overlapping part of receive22's 32 KiB allocation, retained
// by its owner on failed abort/release. The mux uses the first 1024 bytes.
static B *ncm617_scratch(Pair46Work *v) {
    _Static_assert(12288+2048<=32768,"NCM transfer scratch");
    return v->mux.b+12288;
}
#endif

static U wait65(const Host19 *f,U t,Snapshot *s,Rx22 *r,U *cleanup,U *received,U limit) {
    if(!t) { r->os=GetLastError(); return 5; }
    U start=GetTickCount(),rc=0,count=0,error=0;
    for(U i=0;!f->complete(t);i++) {
        int stop=stop19(s);
        if(stop || i>=240 || GetTickCount()-start>=limit) {
            rc=stop?9:6;
            if(!f->abort(t,0)) *cleanup|=1;
            break;
        }
        Sleep(5);
    }
    if(!rc) {
        if(!f->status(t,&count,&error)) { r->os=GetLastError(); rc=7; }
        else if(error) { r->usb=error; rc=7; }
        else *received=count;
    }
    if(!f->release(t)) { *cleanup|=2; if(!rc) rc=11; }
    return rc;
}

static U ncm65_csum(const B *src,const B *dst,U next,const B *data,U len) {
    U sum=0;
    for(U i=0;i<16;i+=2) sum+=((U)src[i]<<8)|src[i+1];
    for(U i=0;i<16;i+=2) sum+=((U)dst[i]<<8)|dst[i+1];
    sum+=(len>>16)+(len&0xffff)+next;
    for(U i=0;i<len;i+=2) {
        U hi=data[i],lo=(i+1<len)?data[i+1]:0;
        sum+=(hi<<8)|lo;
    }
    while(sum>>16) sum=(sum&0xffff)+(sum>>16);
    return (~sum)&0xffff;
}

static U ncm65_pack(B *p,const B *eth,U elen,Ncm65 *c) {
    if(elen<14 || elen>1500) return 0;
    for(U i=0;i<30;i++) p[i]=0; // include the two alignment bytes
    p[0]='N'; p[1]='C'; p[2]='M'; p[3]='H';
    p[4]=12;
    p[6]=(B)c->seq; p[7]=(B)(c->seq>>8);
    p[8]=(B)(30+elen); p[9]=(B)((30+elen)>>8);
    p[10]=12;
    p[12]='N'; p[13]='C'; p[14]='M'; p[15]='0';
    p[16]=16;
    p[20]=30; p[21]=0;
    p[22]=(B)elen; p[23]=(B)(elen>>8);
    memcpy(p+30,eth,elen);
    c->seq++;
    return 30+elen;
}

static U ncm65_ns_peer(B *eth,const B *peerMac,const B *peerIp,
                       const B *localMac,const B *localIp) {
    memcpy(eth,peerMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60; ip[5]=32; ip[6]=58; ip[7]=255;
    memcpy(ip+8,localIp,16); memcpy(ip+24,peerIp,16);
    B *ic=ip+40;
    for(U i=0;i<32;i++) ic[i]=0;
    ic[0]=135; ic[8]=0; // target set below
    memcpy(ic+8,peerIp,16);
#ifdef NEXT621
    ic[24]=1; // Source Link-Layer Address in NS. NA keeps type 2.
#else
    ic[24]=2;
#endif
    ic[25]=1; memcpy(ic+26,localMac,6);
    U sum=ncm65_csum(localIp,peerIp,58,ic,32);
    ic[2]=(B)(sum>>8); ic[3]=(B)sum;
    return 86;
}

static U ncm65_echo(B *eth,const B *peerMac,const B *peerIp,
                    const B *localMac,const B *localIp) {
    memcpy(eth,peerMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60; ip[5]=16; ip[6]=58; ip[7]=64;
    memcpy(ip+8,localIp,16); memcpy(ip+24,peerIp,16);
    B *ic=ip+40;
    for(U i=0;i<16;i++) ic[i]=0;
    ic[0]=128; ic[4]=0x12; ic[5]=0x34; ic[6]=0; ic[7]=1;
    memcpy(ic+8,"CEProbe!",8);
    U sum=ncm65_csum(localIp,peerIp,58,ic,16);
    ic[2]=(B)(sum>>8); ic[3]=(B)sum;
    return 70;
}

#ifdef NEXT628
/* Neutral ff02::1 Echo Request used only to detect when NCM OUT opens.
   It carries no accessory identity fields. */
static U ncm628_probe(B *eth,const B *localMac,const B *localIp) {
    static const B dstMac[6]={0x33,0x33,0,0,0,1};
    static const B dstIp[16]={0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    memcpy(eth,dstMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60; ip[5]=16; ip[6]=58; ip[7]=255;
    memcpy(ip+8,localIp,16); memcpy(ip+24,dstIp,16);
    B *ic=ip+40;
    for(U i=0;i<16;i++) ic[i]=0;
    ic[0]=128; ic[4]=0x62; ic[5]=0x80; ic[6]=0; ic[7]=1;
    U sum=ncm65_csum(localIp,dstIp,58,ic,16);
    ic[2]=(B)(sum>>8); ic[3]=(B)sum;
    return 70;
}
#endif

static U ncm65_na(B *eth,const B *peerMac,const B *peerIp,
                  const B *localMac,const B *localIp) {
    memcpy(eth,peerMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60; ip[5]=32; ip[6]=58; ip[7]=255;
    memcpy(ip+8,localIp,16); memcpy(ip+24,peerIp,16);
    B *ic=ip+40;
    for(U i=0;i<32;i++) ic[i]=0;
    ic[0]=136; ic[4]=0x60;
    memcpy(ic+8,localIp,16);
    ic[24]=2; ic[25]=1; memcpy(ic+26,localMac,6);
    U sum=ncm65_csum(localIp,peerIp,58,ic,32);
    ic[2]=(B)(sum>>8); ic[3]=(B)sum;
    return 86;
}

static U dn65_name(B *p,U at,U cap,const char *s) {
    while(*s) {
        U n=0;
        while(s[n] && s[n]!='.') n++;
        if(!n || n>63 || at+1+n>=cap) return 0;
        p[at++]=(B)n; memcpy(p+at,s,n); at+=n; s+=n;
        if(*s=='.') s++;
    }
    if(at>=cap) return 0;
    p[at++]=0;
    return at;
}

static U dn65_ptr(B *b,U at,const char *owner,const char *target) {
    at=dn65_name(b,at,1200,owner); if(!at) return 0;
    put16link(b+at,12); put16link(b+at+2,0x8001); put32link(b+at+4,120);
    U lp=at+8;
    at=dn65_name(b,lp+2,1200,target); if(!at) return 0;
    put16link(b+lp,at-(lp+2));
    return at;
}

static U dn65_srv(B *b,U at,const char *owner,const char *target) {
    at=dn65_name(b,at,1200,owner); if(!at) return 0;
    put16link(b+at,33); put16link(b+at+2,0x8001); put32link(b+at+4,120);
    U lp=at+8;
#ifdef MDNS622
    /* RDLENGTH precedes priority, weight, port and target (RFC 2782). */
    put16link(b+lp+2,0); put16link(b+lp+4,0); put16link(b+lp+6,7000);
    at=dn65_name(b,lp+8,1200,target); if(!at) return 0;
#else
    put16link(b+lp,0); put16link(b+lp+2,0); put16link(b+lp+4,7000);
    at=dn65_name(b,lp+6,1200,target); if(!at) return 0;
#endif
    put16link(b+lp,at-(lp+2));
    return at;
}

static U dn65_txtadd(B *t,U at,const char *s) {
    U n=0;
    while(s[n]) n++;
    if(n>255 || at+1+n>512) return 0;
    t[at++]=(B)n; memcpy(t+at,s,n);
    return at+n;
}

static U dn65_txt(B *b,U at,const char *owner) {
    static const char *const fields[]={
        "deviceid=02:00:00:00:00:02","features=0x5A7FFFF7,0x1E","flags=0x4",
        "model=CEProbe",NCM65_SRCVERS_TXT,"protovers=1.1",
        "pi=00000000-0000-0000-0000-000000000001",
        "pk=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"};
    B t[512];
    U tl=0;
    for(U i=0;i<8;i++) { tl=dn65_txtadd(t,tl,fields[i]); if(!tl) return 0; }
    at=dn65_name(b,at,1200,owner); if(!at) return 0;
    put16link(b+at,16); put16link(b+at+2,0x8001); put32link(b+at+4,120);
    put16link(b+at+8,tl);
    memcpy(b+at+10,t,tl);
    return at+10+tl;
}

static U dn65_txt_raop(B *b,U at,const char *owner) {
    static const char *const fields[]={
        "txtvers=1","ch=2","cn=0,1,2,3","et=0,3","sv=false","da=true",
        "sr=44100","ss=16","pw=false","vn=65537","tp=UDP","md=0,1,2",
        "sm=false","ek=1","deviceid=02:00:00:00:00:02",
        "features=0x5A7FFFF7,0x1E","srcvers=3.3",
        "pk=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"};
    B t[512];
    U tl=0;
    for(U i=0;i<18;i++) { tl=dn65_txtadd(t,tl,fields[i]); if(!tl) return 0; }
    at=dn65_name(b,at,1200,owner); if(!at) return 0;
    put16link(b+at,16); put16link(b+at+2,0x8001); put32link(b+at+4,120);
    put16link(b+at+8,tl);
    memcpy(b+at+10,t,tl);
    return at+10+tl;
}

static U dn65_aaaa(B *b,U at,const char *owner,const B *ip) {
    at=dn65_name(b,at,1200,owner); if(!at) return 0;
    put16link(b+at,28); put16link(b+at+2,0x8001); put32link(b+at+4,120);
    put16link(b+at+8,16);
    memcpy(b+at+10,ip,16);
    return at+26;
}

static U mdns65_build(B *dns,const B *localIp) {
    for(U i=0;i<12;i++) dns[i]=0;
    dns[2]=0x84; dns[3]=0x00;
    dns[6]=0x00; dns[7]=0x09;
    U at=12;
    at=dn65_ptr(dns,at,"_airplay._tcp.local","CEProbe._airplay._tcp.local"); if(!at) return 0;
    at=dn65_srv(dns,at,"CEProbe._airplay._tcp.local","ceprobe.local"); if(!at) return 0;
    at=dn65_txt(dns,at,"CEProbe._airplay._tcp.local"); if(!at) return 0;
    at=dn65_aaaa(dns,at,"ceprobe.local",localIp); if(!at) return 0;
    at=dn65_ptr(dns,at,"_raop._tcp.local","020000000002@CEProbe._raop._tcp.local"); if(!at) return 0;
    at=dn65_srv(dns,at,"020000000002@CEProbe._raop._tcp.local","ceprobe.local"); if(!at) return 0;
    at=dn65_txt_raop(dns,at,"020000000002@CEProbe._raop._tcp.local"); if(!at) return 0;
    at=dn65_ptr(dns,at,"_services._dns-sd._udp.local","_airplay._tcp.local"); if(!at) return 0;
    at=dn65_ptr(dns,at,"_services._dns-sd._udp.local","_raop._tcp.local"); if(!at) return 0;
    return at;
}

static U mdns65_frame(B *eth,const B *dstMac,const B *peerIp,
                      const B *localMac,const B *localIp,U dport,
                      const B *dns,U dlen) {
    memcpy(eth,dstMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60;
    ip[4]=(B)((8+dlen)>>8); ip[5]=(B)(8+dlen);
    ip[6]=17; ip[7]=255;
    memcpy(ip+8,localIp,16); memcpy(ip+24,peerIp,16);
    B *u=ip+40;
    put16link(u,5353); put16link(u+2,dport); put16link(u+4,8+dlen); put16link(u+6,0);
    memcpy(u+8,dns,dlen);
    U sum=ncm65_csum(localIp,peerIp,17,u,8+dlen);
    u[6]=(B)(sum>>8); u[7]=(B)sum;
    return 14+40+8+dlen;
}

static U ncm65_send_frame(Pair46Work *v,Ncm65 *c,const Host19 *f,
                          const B *eth,U elen) {
#ifdef NEXT617
    if(*v->mux.cleanup || stopped16(v->mux.s)) return 9;
    B *pkt=ncm617_scratch(v);
#else
    B pkt[2048];
#endif
    U nlen=ncm65_pack(pkt,eth,elen,c);
    if(!nlen) return 4;
#ifdef NEXT617
    c->outTry++;
#endif
    U t=f->bulk(c->outPipe,0,0,0x100,nlen,pkt,0);
    U sent=0,nrc=wait65(f,t,&v->mux.s->after,&(Rx22){0},v->mux.cleanup,&sent,300);
#ifdef NEXT617
    if(nrc==6) c->outTimeout++;
    if(!nrc && sent==nlen) {
        if(!c->outOk) c->firstOutMs=GetTickCount()-c->startTick;
        c->outOk++;
    }
#endif
    if(nrc) return nrc;
    return sent==nlen?0:8;
}

#ifdef NEXT628
__attribute__((unused))
#endif
static U ncm65_send_mdns(Pair46Work *v,Ncm65 *c,const Host19 *f,
                         const B *localMac,const B *localIp) {
    static const B mdnsIp[16]={0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb};
    static const B mdnsMac[6]={0x33,0x33,0,0,0,0xfb};
    B dresp[1400],eth2[1500];
    U dl=mdns65_build(dresp,localIp);
    if(!dl) return 4;
    U elen=mdns65_frame(eth2,mdnsMac,mdnsIp,localMac,localIp,5353,dresp,dl);
    return ncm65_send_frame(v,c,f,eth2,elen);
}

#ifdef NEXT628
static U ncm628_start(Pair46Work *v,Ncm65 *c,U again) {
    LinkState *s=v->mux.s;
    U csmLen=0,startStart=GetTickCount();
    c->startTries++;
    U src=post64_start_session(v,&csmLen);
    U doneAt=GetTickCount();
    s->pair.startMs=doneAt-startStart;
    if(!src) {
        s->pair.startResult=1; s->pair.startLen=csmLen; s->pair.startIO=0;
        if(!c->startCount) {
            c->startCount=1;
            c->firstStartMs=doneAt-c->startTick;
        } else {
            c->startRetry++; c->startCount++;
            if(again) c->startAgainMs=doneAt-c->startTick;
        }
        return 0;
    }
    s->pair.startResult=src==4?2:3; s->pair.startIO=src;
    return src;
}
#endif

static U ncm65_get32(const B *p) {
    return ((U)p[0]<<24)|((U)p[1]<<16)|((U)p[2]<<8)|p[3];
}

static U ncm65_find(const B *p,U n,const char *needle,U m) {
    if(m==0 || n<m) return 0xffffffffu;
    for(U i=0;i+m<=n;i++) {
        U j=0;
        while(j<m && p[i+j]==(B)needle[j]) j++;
        if(j==m) return i;
    }
    return 0xffffffffu;
}

static U ncm65_cseq(const B *p,U n) {
    static const char key[]="CSeq:";
    for(U i=0;i+5<n;i++) {
        U j=0;
        while(j<5 && p[i+j]==(B)key[j]) j++;
        if(j==5) {
            U at=i+5,v=0,seen=0;
            while(at<n && (p[at]==' ' || p[at]=='\t')) at++;
            while(at<n && p[at]>='0' && p[at]<='9') { v=v*10+(U)(p[at]-'0'); at++; seen=1; }
            if(seen) return v;
        }
    }
    return 1;
}

static void ncm65_put(B *p,U *at,const char *s) {
    while(*s) p[(*at)++]=(B)*s++;
}

static void ncm65_putu(B *p,U *at,U v) {
    B tmp[12]; U n=0;
    if(!v) { p[(*at)++]='0'; return; }
    while(v && n<sizeof(tmp)) { tmp[n++]=(B)('0'+v%10); v/=10; }
    while(n) p[(*at)++]=tmp[--n];
}

#ifdef NEXT614
static U ncm65_send_tcp(Pair46Work *v,Ncm65 *c,const Host19 *f,
                        const B *peerMac,const B *peerIp,
                        const B *localMac,const B *localIp,
                        U sport,U dport,U seq,U ack,B flags,
                        const B *payload,U plen) {
    if(plen>1300) return 4;
    B eth[1500];
    memcpy(eth,peerMac,6); memcpy(eth+6,localMac,6);
    eth[12]=0x86; eth[13]=0xdd;
    B *ip=eth+14;
    for(U i=0;i<40;i++) ip[i]=0;
    ip[0]=0x60; ip[4]=(B)((20+plen)>>8); ip[5]=(B)(20+plen);
    ip[6]=6; ip[7]=64;
    memcpy(ip+8,localIp,16); memcpy(ip+24,peerIp,16);
    B *t=ip+40;
    for(U i=0;i<20;i++) t[i]=0;
    put16link(t,sport); put16link(t+2,dport);
    put32link(t+4,seq); put32link(t+8,ack);
    t[12]=0x50; t[13]=flags; put16link(t+14,65535);
    if(plen) memcpy(t+20,payload,plen);
    U sum=ncm65_csum(localIp,peerIp,6,t,20+plen);
    put16link(t+16,sum);
    return ncm65_send_frame(v,c,f,eth,14+40+20+plen);
}

#ifdef NEXT616
static void ncm65_req_summary(const B *p,U n,Ncm65 *c) {
    U ml=0;
    while(ml<n && ml<16 && p[ml]!=' ' && p[ml]!='\r' && p[ml]!='\n') ml++;
    if(ml>=3 && p[0]=='G' && p[1]=='E' && p[2]=='T') c->nextMethod=1;
    else if(ml>=4 && p[0]=='P' && p[1]=='O' && p[2]=='S' && p[3]=='T') c->nextMethod=2;
    else if(ml>=5 && p[0]=='S' && p[1]=='E' && p[2]=='T' && p[3]=='U' && p[4]=='P') c->nextMethod=4;
    else if(ml>=6 && p[0]=='R' && p[1]=='E' && p[2]=='C' && p[3]=='O' && p[4]=='R' && p[5]=='D') c->nextMethod=5;
    else if(ml>=6 && p[0]=='O' && p[1]=='P' && p[2]=='T' && p[3]=='I' && p[4]=='O' && p[5]=='N') c->nextMethod=3;
    else c->nextMethod=7;
    if(ncm65_find(p,n,"/pair-setup",11)!=0xffffffffu) c->nextPath=1;
    else if(ncm65_find(p,n,"/pair-verify",12)!=0xffffffffu) c->nextPath=2;
    else if(ncm65_find(p,n,"/feedback",9)!=0xffffffffu) c->nextPath=3;
    else if(ncm65_find(p,n,"/command",8)!=0xffffffffu) c->nextPath=4;
    else if(ncm65_find(p,n,"/info",5)!=0xffffffffu) c->nextPath=5;
    else c->nextPath=6;
    c->nextLen=n;
}
#endif

static void ncm65_rtsp_info(Pair46Work *v,Ncm65 *c,const Host19 *f,
                            const B *peerMac,const B *peerIp,
                            const B *localMac,const B *localIp,U cseq) {
    B *resp=LocalAlloc(0x40,4096);
    if(!resp) { if(!c->err) c->err=15; return; }
    U at=0;
    ncm65_put(resp,&at,"RTSP/1.0 200 OK\r\nCSeq: ");
    ncm65_putu(resp,&at,cseq);
    ncm65_put(resp,&at,"\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: ");
    ncm65_putu(resp,&at,airplay_info_len);
    ncm65_put(resp,&at,"\r\n\r\n");
    memcpy(resp+at,airplay_info_plist,airplay_info_len);
    at+=airplay_info_len;
    U off=0,rc=0;
    while(off<at) {
        U chunk=at-off;
        if(chunk>1300) chunk=1300;
        rc=ncm65_send_tcp(v,c,f,peerMac,peerIp,localMac,localIp,7000,c->tcpPort,
                          c->tcpServerSeq,c->tcpClientSeq,0x18,resp+off,chunk);
        if(rc) { if(!c->err) c->err=rc; break; }
        c->tcpServerSeq+=chunk;
        off+=chunk;
    }
    if(!rc && off==at) {
        c->rtspInfo++;
#ifdef NEXT627
        if(c->rtspInfo==1) c->firstInfoMs=GetTickCount()-c->startTick;
#endif
    }
    LocalFree(resp);
}
#endif

static void ncm65_probe_peer(Pair46Work *v,Ncm65 *c,const Host19 *f,
                             const B *localMac,const B *localIp) {
    B eth[128];
#ifdef NEXT621
    if(c->probeSent>=2) return;
    Round621 *r=&c->attempt[c->probeSent];
    memcpy(r->ip,c->peer,16); memcpy(r->mac,c->peerMac,6);
    r->nsTick=GetTickCount();
#endif
    U elen=ncm65_ns_peer(eth,c->peerMac,c->peer,localMac,localIp);
    U rc=ncm65_send_frame(v,c,f,eth,elen);
#ifdef NEXT628
    if(rc && rc!=6 && !c->err) c->err=rc;
#else
    if(rc && !c->err) c->err=rc;
#endif
    elen=ncm65_echo(eth,c->peerMac,c->peer,localMac,localIp);
#ifdef NEXT621
    if(!rc) { r->nsPending=1; c->nsOk++; }
    B *ic=eth+54;
    ic[2]=ic[3]=0;
    ic[7]=(B)(c->probeSent+1);
    r->echoTick=GetTickCount();
    memcpy(ic+12,&r->echoTick,4);
    memcpy(r->echo,ic+4,sizeof(r->echo));
    U check=ncm65_csum(localIp,r->ip,58,ic,16);
    ic[2]=(B)(check>>8); ic[3]=(B)check;
#endif
    rc=ncm65_send_frame(v,c,f,eth,elen);
#ifdef NEXT621
    if(!rc) { r->echoPending=1; c->echoOk++; }
#endif
#ifdef NEXT628
    if(rc && rc!=6 && !c->err) c->err=rc;
#else
    if(rc && !c->err) c->err=rc;
#endif
    c->probeSent++;
}

static int ncm65_eq(const B *a,const B *b) {
    for(U i=0;i<16;i++) if(a[i]!=b[i]) return 0;
    return 1;
}

static int dn65_streq(const char *a,const char *b) {
    while(*a && *b) { if(*a!=*b) return 0; a++; b++; }
    return !*a && !*b;
}

#ifdef NEXT623
#include "mdns623.h"
#endif
static U dn65_hash(const char *s) {
    U h=2166136261u;
    while(*s) { h^=(B)*s++; h*=16777619u; }
    return h;
}

static void dn65_questions(const B *dns,U n,Ncm65 *c) {
    if(n<12) return;
    U qd=((U)dns[4]<<8)|dns[5],at=12;
    for(U q=0;q<qd;q++) {
        char name[160]; U nl=0;
        while(at<n && dns[at]) {
            U l=dns[at];
            if(l&0xc0 || l>63 || at+1+l>n) return;
            if(nl && nl<159) name[nl++]='.';
            for(U i=0;i<l;i++) {
                B ch=dns[at+1+i];
                if(ch>='A' && ch<='Z') ch+=32;
                if(nl<159) name[nl++]=(char)ch;
            }
            at+=1+l;
        }
        if(at>=n || dns[at]) return;
        at++;
        if(at+4>n) return;
        name[nl]=0;
        U qt=((U)dns[at]<<8)|dns[at+1];
        if(qt==12) c->mdnsPtrQ++;
        else if(qt==33) c->mdnsSrvQ++;
        else if(qt==16) c->mdnsTxtQ++;
        else if(qt==28) c->mdnsAaaaQ++;
        else c->mdnsOtherQ++;
        if(dn65_streq(name,"_airplay._tcp.local")) c->mdnsAirplay++;
        else if(dn65_streq(name,"_raop._tcp.local")) c->mdnsRaop++;
        else if(dn65_streq(name,"_services._dns-sd._udp.local")) c->mdnsServices++;
        else if(dn65_streq(name,"_carplay-ctrl._tcp.local")) c->mdnsCarplayCtrl++;
        else if(dn65_streq(name,"_companion-link._tcp.local")) c->mdnsCompanion++;
        else {
            c->mdnsOtherName++;
            c->mdnsNameLen=nl;
            c->mdnsNameHash=dn65_hash(name);
        }
        at+=4;
    }
}

#ifdef NEXT621
// NA has no sequence; associate only within one second of the latest
// successful solicitation. Echo can match either outstanding sequence.
static void reply621(Ncm65 *c,const B *eth,const B *ip,U n,
                     const B *localMac,const B *localIp) {
    const B *ic=ip+40;
    if(ic[0]==136) c->naSeen++; else c->echoSeen++;
    if(ic[1] || memcmp(eth,localMac,6) || memcmp(ip+24,localIp,16) ||
       ncm65_csum(ip+8,ip+24,58,ic,n)) return;
    U now=GetTickCount();
    for(U i=c->probeSent;i;i--) {
        Round621 *r=&c->attempt[i-1];
        if(memcmp(eth+6,r->mac,6) || memcmp(ip+8,r->ip,16)) continue;
        if(ic[0]==136) {
            U dt=now-r->nsTick;
            if(!r->nsPending || dt>=1000 || ip[7]!=255 || !(ic[4]&0x40) ||
               memcmp(ic+8,r->ip,16)) return;
            for(U at=24;at<n;) {
                if(n-at<2 || !ic[at+1]) return;
                U size=ic[at+1]*8;
                if(size>n-at || (ic[at]==2 && (size!=8 || memcmp(ic+at+2,r->mac,6)))) return;
                at+=size;
            }
            r->nsPending=0;
#ifdef NEXT627
            if(!c->peerNa && !c->firstPeerNaMs) c->firstPeerNaMs=now-c->startTick;
#endif
            if(!c->peerNa++) c->naMs=dt;
            return;
        }
        if(n==16 && r->echoPending && !memcmp(ic+4,r->echo,12)) {
            r->echoPending=0;
            if(!c->echoReply++) c->echoMs=now-r->echoTick;
            return;
        }
    }
}
#endif

static void ncm65_handle(Pair46Work *v,Ncm65 *c,const Host19 *f,U h,
                         const B *localMac,const B *localIp,B *buf,U n) {
    if(n<28 || le32_21(buf)!=0x484d434e || le16_21(buf+4)!=12) { c->err=2; return; }
    U total=le16_21(buf+8),ndp=le16_21(buf+10);
    if(total<28 || total>n || ndp<12 || (ndp&3) || ndp+8>total) { c->err=3; return; }
    B *d=buf+ndp;
    U dl=le16_21(d+4);
    if(dl<16 || (dl&3) || ndp+dl>total || le32_21(d)!=0x304d434e) { c->err=4; return; }
    for(U j=8;j+4<=dl-4;j+=4) {
        U at=le16_21(d+j),bytes=le16_21(d+j+2);
        if(!at && !bytes) break;
        if(bytes<54 || at+bytes>total) continue;
        B *e=buf+at;
#ifdef NEXT628
        if(e[12]==0x08 && e[13]==0x00) { c->ipv4++; continue; }
        if(e[12]==0x08 && e[13]==0x06) { c->arp++; continue; }
#endif
        if(e[12]!=0x86 || e[13]!=0xdd) continue;
        B *ip=e+14;
        if(ip[0]>>4!=6) continue;
        U plen=((U)ip[4]<<8)|ip[5];
        if(plen>bytes-54) continue;
#ifdef NEXT617
        if(!c->frames) c->firstFrameMs=GetTickCount()-c->startTick;
#endif
        c->frames++;
        if(ip[8]==0xfe && ip[9]==0x80 && !ncm65_eq(ip+8,localIp)) {
#ifdef NEXT621
            if(c->peerSeen) {
                if(memcmp(c->peer,ip+8,16)) c->peerIpChanges++;
                if(memcmp(c->peerMac,e+6,6)) c->peerMacChanges++;
            }
#endif
            memcpy(c->peer,ip+8,16);
            memcpy(c->peerMac,e+6,6);
            c->peerSeen=1;
        }
        if(ip[6]==58 && plen>=8) {
            B *ic=ip+40;
            if(ic[0]==135 && plen>=24 && ncm65_eq(ic+8,localIp)) {
#ifdef NEXT627
                if(!c->ns && !c->firstNsMs) c->firstNsMs=GetTickCount()-c->startTick;
#endif
                c->ns++;
                B eth[128];
                U elen=ncm65_na(eth,e+6,ip+8,localMac,localIp);
                U rc=ncm65_send_frame(v,c,f,eth,elen);
                if(!rc) c->na++; else if(!c->err) c->err=rc;
#ifdef NEXT621
            } else if((ic[0]==136 && plen>=24) || ic[0]==129) {
                reply621(c,e,ip,plen,localMac,localIp);
#else
            } else if(ic[0]==136 && plen>=24) {
                if(ncm65_eq(ic+8,c->peer)) c->peerNa++;
            } else if(ic[0]==129) {
                c->echoReply++;
#endif
            } else if(!(ic[0]==135 && plen>=24 && ncm65_eq(ic+8,localIp))) {
#ifdef NEXT628
                if(ic[0]==133) c->rs++;
                else if(ic[0]==134) c->ra++;
                else if(ic[0]>=130 && ic[0]<=132) c->mld++;
                else c->icmpOther++;
#else
                c->icmpOther++;
#endif
            }
        } else if(ip[6]==17 && plen>=8) {
            B *u=ip+40;
            U dport=((U)u[2]<<8)|u[3];
            if(dport==5353 && plen>=20) {
                c->mdns++;
                B *dns=u+8;
#ifdef NEXT623
                if(dns[2]&0x80) observe623(c,e,ip,plen,localMac,localIp);
#endif
                if(!(dns[2]&0x80)) {
                    c->mdnsQuery++;
                    dn65_questions(dns,plen-8,c);
#ifndef NEXT628
                    U mrc=ncm65_send_mdns(v,c,f,localMac,localIp);
                    if(!mrc) c->mdnsReply++; else if(!c->err) c->err=mrc;
#endif
                }
            } else {
#ifdef NEXT628
                if(dport==546 || dport==547) c->dhcp6++;
                else c->udpOther++;
#else
                c->udpOther++;
#endif
            }
        } else if(ip[6]==6 && plen>=20) {
            B *tcp=ip+40;
            U sport=((U)tcp[0]<<8)|tcp[1],dport=((U)tcp[2]<<8)|tcp[3];
#ifdef NEXT614
            U doff=(U)(tcp[12]>>4)*4;
            U seq=ncm65_get32(tcp+4),ack=ncm65_get32(tcp+8);
            B flags=tcp[13];
#ifdef NEXT627
#ifdef NEXT628
            if(doff>=20 && doff<=plen && (flags&2) && !(flags&0x10) && !(flags&4)) {
                if(!c->synAny) {
                    c->firstSynMs=GetTickCount()-c->startTick;
                    c->firstSynPort=dport;
                    c->firstSynLocal=ncm65_eq(ip+24,localIp)?1:2;
                }
                c->synAny++;
            }
#else
            if(doff>=20 && doff<=plen && ncm65_eq(ip+24,localIp) &&
               (flags&2) && !(flags&0x10) && !(flags&4)) {
                if(!c->synAny) {
                    c->firstSynMs=GetTickCount()-c->startTick;
                    c->firstSynPort=dport;
                }
                c->synAny++;
            }
#endif
#endif
#ifdef NEXT617
            // Count only incoming attempts to the advertised endpoint.
            // A SYN-ACK or another host's traffic is not a connection request.
            if(doff<20 || doff>plen || dport!=7000 || !ncm65_eq(ip+24,localIp) ||
               (flags&4) || ((flags&2) && (flags&0x11))) {
                c->tcpOther++;
                continue;
            }
#endif
            U dlen=plen>=doff?plen-doff:0;
            B *data=tcp+doff;
            if(dport==7000 && (flags&2) && !(flags&16)) {
                c->syn++;
#ifdef NEXT617
                memcpy(c->tcpPeer,ip+8,16);
                c->sentSynAck=c->handshakeOk=c->infoDone=0;
#endif
                c->tcpPort=sport;
                c->tcpClientSeq=seq+1;
                c->tcpServerSeq=0x12345678u;
                c->tcpReqLen=0;
                c->tcpRespDone=0;
                U rc=ncm65_send_tcp(v,c,f,e+6,ip+8,localMac,localIp,7000,sport,
                                    c->tcpServerSeq,c->tcpClientSeq,0x12,0,0);
                if(!rc) {
                    c->tcpSynAck++; c->tcpServerSeq++;
#ifdef NEXT617
                    c->sentSynAck=1;
#endif
                }
                else if(!c->err) c->err=rc;
            } else if(c->tcpSynAck && sport==c->tcpPort && (flags&16)) {
#ifdef NEXT617
                if(!c->sentSynAck || !ncm65_eq(ip+8,c->tcpPeer)) { c->tcpOther++; continue; }
                if(!c->handshakeOk) {
                    if(ack!=c->tcpServerSeq || seq!=c->tcpClientSeq) continue;
                    c->handshakeOk=c->tcpEstablished=1;
                }
#else
                if(ack==c->tcpServerSeq && !c->tcpEstablished) c->tcpEstablished=1;
#endif
                if(dlen && seq==c->tcpClientSeq) {
                    U room=sizeof(c->tcpReq)-c->tcpReqLen;
                    if(dlen>room) dlen=room;
                    if(dlen) {
                        memcpy(c->tcpReq+c->tcpReqLen,data,dlen);
                        c->tcpReqLen+=dlen;
                        c->tcpClientSeq+=dlen;
#ifdef NEXT627
                        if(!c->tcpData) c->firstDataMs=GetTickCount()-c->startTick;
#endif
                        c->tcpData++;
                        ncm65_send_tcp(v,c,f,e+6,ip+8,localMac,localIp,7000,sport,
                                       c->tcpServerSeq,c->tcpClientSeq,0x10,0,0);
                    }
                    if(ncm65_find(c->tcpReq,c->tcpReqLen,"\r\n\r\n",4)!=0xffffffffu) {
                        if(ncm65_find(c->tcpReq,c->tcpReqLen,"/info",5)!=0xffffffffu) {
                            ncm65_rtsp_info(v,c,f,e+6,ip+8,localMac,localIp,ncm65_cseq(c->tcpReq,c->tcpReqLen));
#ifdef NEXT616
                            c->infoDone=1;
#endif
                        }
#ifdef NEXT616
                        else if(c->infoDone) ncm65_req_summary(c->tcpReq,c->tcpReqLen,c);
#endif
                        c->tcpReqLen=0;
                    }
                }
            } else if(dport==7000 && (flags&2)) c->syn++;
            else c->tcpOther++;
#else
            if(dport==7000 && (tcp[13]&2)) c->syn++; else c->tcpOther++;
#endif
        } else if(ip[6]==58) {
            c->icmpOther++;
        }
    }
}

#ifdef NEXT616
static U ncm65_desc(const Host19 *f,U h,Snapshot *snap,U *cleanup,B type,B idx,U lang,B *buf,U len,U *got) {
    if(!f->descriptor) return 5;
    U flags=0x180;
#ifdef NEXT617
    if(stop19(snap) || *cleanup) return 9;
    // A string returned into a 256-byte buffer normally ends in a short
    // transfer. Check its own bLength below before using any characters.
    if(type==3) flags|=0x200;
#endif
    U t=f->descriptor(h,0,0,flags,type,idx,lang,(W)len,buf);
    if(!t) return 5;
    Rx22 io; io.usb=io.os=0; U n=0;
    U rc=wait65(f,t,snap,&io,cleanup,&n,1000);
    if(got) *got=n;
    return rc;
}

#ifdef NEXT619
static U ncm65_decode_mac(B *str,U n,B *out) {
    U sl=str[0]; if(sl>n) sl=n;
    char hx[13]; U hn=0;
    for(U p=2;p+1<sl;p+=2) {
        B ch=str[p];
#ifdef NEXT617
        if(str[p+1]) return 0;
        if(ch==':' || ch=='-') continue;
        if(hn==12) return 0;
#else
        if(hn==12) break;
#endif
        if((ch>='0'&&ch<='9') || (ch>='a'&&ch<='f') || (ch>='A'&&ch<='F')) hx[hn++]=(char)ch;
#ifdef NEXT617
        else return 0;
#endif
    }
    if(hn!=12) return 0;
    B parsed[6];
    for(U j=0;j<6;j++) {
        B a=hx[j*2],b=hx[j*2+1];
        U va=(a<='9')?(a-'0'):((a|32)-'a'+10);
        U vb=(b<='9')?(b-'0'):((b|32)-'a'+10);
        parsed[j]=(B)((va<<4)|vb);
    }
#ifdef NEXT617
    U any=0;
    for(U j=0;j<6;j++) any|=parsed[j];
    if(!any || (parsed[0]&1)) return 0;
#endif
    memcpy(out,parsed,sizeof(parsed));
    return 1;
}

#include "mac619.h"
#else
static U ncm65_read_mac(const Host19 *f,U h,Snapshot *snap,U *cleanup,B *cfg) {
    B *head=cfg,*str=cfg;
    U n=0;
    for(U i=0;i<8;i++) {
        U rc=ncm65_desc(f,h,snap,cleanup,2,(B)i,0,head,9,&n);
        if(rc || n<9 || head[0]<9 || head[1]!=2) break;
        if(head[5]!=5) continue;
        U len=(U)head[2]|((U)head[3]<<8);
        if(len<9 || len>512) break;
        rc=ncm65_desc(f,h,snap,cleanup,2,(B)i,0,cfg,len,&n);
        if(rc || n<len) break;
        U off=0,cur=0,macidx=0;
        while(off+2<=len) {
            U dl=cfg[off],dt=cfg[off+1];
            if(dl<2 || off+dl>len) break;
            if(dt==4 && dl>=9) cur=cfg[off+2];
            else if(dt==0x24 && cur==2 && dl>=4 && cfg[off+2]==0x0f) macidx=cfg[off+3];
            off+=dl;
        }
        if(!macidx) break;
        rc=ncm65_desc(f,h,snap,cleanup,3,(B)macidx,0x0409,str,256,&n);
        if(rc || n<4 || str[0]<4 || str[1]!=3) break;
#ifdef NEXT617
        if(n>256 || str[0]>n || (str[0]&1)) break;
#endif
        U sl=str[0]; if(sl>n) sl=n;
        char hx[13]; U hn=0;
        for(U p=2;p+1<sl;p+=2) {
            B ch=str[p];
#ifdef NEXT617
            if(str[p+1]) return 0;
            if(ch==':' || ch=='-') continue;
            if(hn==12) return 0;
#else
            if(hn==12) break;
#endif
            if((ch>='0'&&ch<='9') || (ch>='a'&&ch<='f') || (ch>='A'&&ch<='F')) hx[hn++]=(char)ch;
#ifdef NEXT617
            else return 0;
#endif
        }
        if(hn!=12) break;
        B parsed[6];
        for(U j=0;j<6;j++) {
            B a=hx[j*2],b=hx[j*2+1];
            U va=(a<='9')?(a-'0'):((a|32)-'a'+10);
            U vb=(b<='9')?(b-'0'):((b|32)-'a'+10);
            parsed[j]=(B)((va<<4)|vb);
        }
#ifdef NEXT617
        U any=0;
        for(U j=0;j<6;j++) any|=parsed[j];
        if(!any || (parsed[0]&1)) return 0;
#endif
        memcpy(ncmHostMac,parsed,sizeof(parsed));
        return 1;
    }
    return 0;
}
#endif
#endif

#ifdef NEXT617
#include "ncm617.h"
#endif

#ifdef NEXT637
__attribute__((unused))
#endif
static void ncm65_probe(Pair46Work *v) {
    LinkState *s=v->mux.s;
    Snapshot *snap=&s->after;
    const Host19 *f=v->mux.a;
    U *cleanup=v->mux.cleanup,h=host65;
    Ncm65 c;
    for(U i=0;i<sizeof(c);i++) ((B*)&c)[i]=0;
    U start=GetTickCount();
    Rx22 io;
    io.usb=io.os=0;
#if defined(NEXT617)
    // Endpoints and pipe ownership are selected in ncm617_open().
#elif defined(NEXT615)
#ifndef NEXT616
    static const B epIn[7]={7,5,0x87,2,0,2,0};
#endif
    static const B epOut[7]={7,5,0x05,2,0,2,0};
#else
    static const B epIn[7]={7,5,0x88,2,0,2,0};
    static const B epOut[7]={7,5,0x06,2,0,2,0};
#endif
#ifdef NEXT616
    const B *localMac=ncmHostMac;
#else
    static const B localMac[6]={2,0,0,0,0,2};
#endif
    static const B localIp[16]={0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,2};
    B *buf=0;
    U alt=0;
    U t=0,rc=0;
#ifndef NEXT616
    U count=0;
#endif
#ifdef NEXT617
    rc=ncm617_open(v,&c,&alt);
    if(rc || *cleanup || stop19(snap)) { c.err=rc?rc:9; goto done; }
    s->pair.ncmStage=5;
#else
    if(!h || !f->setAlt || !f->open || !f->close || !f->bulk) { c.err=14; goto done; }
#ifdef NEXT616
    {
        U any=0;
        for(U i=0;i<6;i++) any|=ncmHostMac[i];
        if(!any) { ncmHostMac[0]=2; ncmHostMac[5]=2; }
    }
    B cfg[512];
    ncm65_read_mac(f,h,snap,cleanup,cfg);
    if(!ncm3InPipe) { c.err=12; goto done; }
    c.inPipe=ncm3InPipe;
#else
#ifdef NEXT615
    t=f->setAlt(h,0,0,0x100,3,1);
#else
    t=f->setAlt(h,0,0,0x100,5,1);
#endif
    rc=wait65(f,t,snap,&io,cleanup,&count,500);
    if(rc || count) { c.err=rc?rc:8; goto done; }
    alt=1;
    c.inPipe=f->open(h,epIn);
    if(!c.inPipe) { c.err=12; goto done; }
#endif
    c.outPipe=f->open(h,epOut);
    if(!c.outPipe) { c.err=12; goto close_in; }
#endif
    buf=LocalAlloc(0x40,32768);
#ifdef NEXT617
    if(!buf) { c.err=15; goto done; }
    s->pair.ncmStage=6;
#else
    if(!buf) { c.err=15; goto close_out; }
#endif
    c.open=1;
#ifdef NEXT628
    c.startTick=GetTickCount();
    {
        U begin=c.startTick,nextProbe=begin,nextMuxPoll=begin+500,nextProbeOut=begin;
        U nextStartFail=begin+1000,nextStartRetry=begin;
        ncm628_start(v,&c,0);
        while(GetTickCount()-begin<NCM65_WINDOW_MS && !stop19(snap) && !*cleanup) {
            U now=GetTickCount();
            if(now>=nextMuxPoll) {
                U mk=0,ml=0,mr=0;
                poll627=1;
                for(U q=0;q<8;q++) {
                    mr=post60_read_msg(v,GetTickCount(),q?0:20,&mk,&ml);
                    if(mr!=P60_MSG) break;
                    if(c.muxMsgCount<16) {
                        c.muxKind[c.muxMsgCount]=mk; c.muxLen[c.muxMsgCount]=ml;
                        c.muxMsgCount++;
                    } else c.muxMsgOverflow++;
                }
                poll627=0;
                nextMuxPoll=GetTickCount()+500;
            }
            if(*cleanup || stop19(snap)) break;
            now=GetTickCount();
            if(!c.outOk && !c.frames && now>=nextProbeOut) {
                B eth[128]; U elen=ncm628_probe(eth,localMac,localIp);
                U prc=ncm65_send_frame(v,&c,f,eth,elen);
                if(prc && prc!=6 && !c.err) c.err=prc;
                now=GetTickCount();
                nextProbeOut=now+800;
            }
            if(!c.startCount && c.startTries<2 && now>=nextStartFail) {
                ncm628_start(v,&c,0);
                nextStartFail=now+1000;
            }
            if(!c.linkOpenSeen && (c.outOk || c.frames)) {
                c.linkOpenSeen=1;
                if(c.frames && (!c.outOk || c.firstFrameMs<c.firstOutMs))
                    c.linkReadyMs=c.firstFrameMs;
                else c.linkReadyMs=c.firstOutMs;
                c.linkOpenTick=now;
                nextStartRetry=now+2000;
            }
            if(c.linkOpenSeen && !c.againDone && !c.synAny && !c.syn &&
               c.startCount && c.startTries<3 && now>=nextStartRetry) {
                c.againDone=1;
                ncm628_start(v,&c,1);
            }
            if(c.peerSeen && c.probeSent<2 && now>=nextProbe) {
                Round621 *pending=c.probeSent ? &c.attempt[c.probeSent-1] : 0;
                if(!pending || !pending->nsPending || now-pending->nsTick>=1000) {
                    ncm65_probe_peer(v,&c,f,localMac,localIp);
                    nextProbe=now+1000;
                    if(*cleanup || stop19(snap)) break;
                }
            }
            if(*cleanup || stop19(snap)) break;
            if(GetTickCount()-begin>=NCM65_WINDOW_MS) break;
            c.inTry++;
            t=f->bulk(c.inPipe,0,0,0x380,32768,buf,0);
            U n=0;
            rc=wait65(f,t,snap,&io,cleanup,&n,200);
            if(rc==6) c.inTimeout++;
            if(!rc && n>32768) rc=8;
            if(rc==6) continue;
            if(rc) { c.err=rc; break; }
            if(!n) continue;
            c.blocks++;
            ncm65_handle(v,&c,f,h,localMac,localIp,buf,n);
        }
    }
#elif defined(NEXT627)
    c.startTick=GetTickCount();
    {
        U begin=c.startTick,nextAnnounce=begin,nextProbe=begin,nextMuxPoll=begin+500,nextStartRetry=begin;
        while(GetTickCount()-begin<NCM65_WINDOW_MS && !stop19(snap) && !*cleanup) {
            U now=GetTickCount();
            if(c.mdnsAnnounce<3 && now>=nextAnnounce) {
                U arc=ncm65_send_mdns(v,&c,f,localMac,localIp);
                if(!arc) c.mdnsAnnounce++; else if(!c.err) c.err=arc;
                nextAnnounce=now+1000;
            }
            if(now>=nextMuxPoll) {
                U mk=0,ml=0,mr=0;
                poll627=1;
                for(U q=0;q<8;q++) {
                    mr=post60_read_msg(v,GetTickCount(),q?0:20,&mk,&ml);
                    if(mr!=P60_MSG) break;
                    if(c.muxMsgCount<16) {
                        c.muxKind[c.muxMsgCount]=mk; c.muxLen[c.muxMsgCount]=ml;
                        c.muxMsgCount++;
                    } else c.muxMsgOverflow++;
                    if(mk==0x4300) c.startTrigger=1;
                }
                poll627=0;
                nextMuxPoll=GetTickCount()+500;
            }
            if(*cleanup || stop19(snap)) break;
            now=GetTickCount();
            if(c.peerSeen && c.probeSent<2 && now>=nextProbe) {
                Round621 *pending=c.probeSent ? &c.attempt[c.probeSent-1] : 0;
                if(!pending || !pending->nsPending || now-pending->nsTick>=1000) {
                    ncm65_probe_peer(v,&c,f,localMac,localIp);
                    nextProbe=now+1000;
                    if(*cleanup || stop19(snap)) break;
                }
            }
            if(c.peerSeen && !c.readySeen &&
               (c.peerNa>=1 || now-c.startTick>=NCM627_READY_FALLBACK_MS)) {
                c.readySeen=1;
                c.linkReadyMs=now-c.startTick;
                nextStartRetry=now;
            }
            if(c.readySeen && c.startTries<3 && (now>=nextStartRetry || c.startTrigger)) {
                c.startTrigger=0;
                c.startTries++;
                U csmLen=0,startStart=GetTickCount();
                U src=post64_start_session(v,&csmLen);
                U doneAt=GetTickCount();
                if(!src) {
                    s->pair.startResult=1; s->pair.startLen=csmLen; s->pair.startIO=0;
                    if(!c.startCount) {
                        c.startCount=1;
                        c.firstStartMs=doneAt-c.startTick;
                    } else { c.startRetry++; c.startCount++; }
                    nextStartRetry=doneAt+2000;
                } else {
                    s->pair.startResult=src==4?2:3; s->pair.startIO=src;
                    nextStartRetry=doneAt+1000;
                }
                s->pair.startMs=doneAt-startStart;
            }
            if(*cleanup || stop19(snap)) break;
            if(GetTickCount()-begin>=NCM65_WINDOW_MS) break;
            c.inTry++;
            t=f->bulk(c.inPipe,0,0,0x380,32768,buf,0);
            U n=0;
            rc=wait65(f,t,snap,&io,cleanup,&n,200);
            if(rc==6) c.inTimeout++;
            if(!rc && n>32768) rc=8;
            if(rc==6) continue;
            if(rc) { c.err=rc; break; }
            if(!n) continue;
            c.blocks++;
            ncm65_handle(v,&c,f,h,localMac,localIp,buf,n);
        }
    }
#else
#ifdef NEXT615
    {
        U csmLen=0,startStart=GetTickCount();
#ifdef NEXT617
        c.startTick=startStart;
#endif
        U src=post64_start_session(v,&csmLen);
        if(!src) { s->pair.startResult=1; s->pair.startLen=csmLen; s->pair.startIO=0; }
        else { s->pair.startResult=src==4?2:3; s->pair.startIO=src; }
        s->pair.startMs=GetTickCount()-startStart;
    }
#endif
    U begin=GetTickCount(),nextAnnounce=begin,nextProbe=begin,nextMuxPoll=begin+500,nextStartRetry=begin+1000;
    while(GetTickCount()-begin<6000 && !stop19(snap) && !*cleanup) {
        U now=GetTickCount();
        if(c.mdnsAnnounce<3 && now>=nextAnnounce) {
            U arc=ncm65_send_mdns(v,&c,f,localMac,localIp);
            if(!arc) c.mdnsAnnounce++; else if(!c.err) c.err=arc;
            nextAnnounce=now+1000;
        }
#ifndef NEXT621
        if(c.peerSeen && c.probeSent<2 && now>=nextProbe) {
            ncm65_probe_peer(v,&c,f,localMac,localIp);
            nextProbe=now+1000;
        }
#endif
#ifdef NEXT612
#ifdef NEXT621
        /* A rejected frame must not let a blocking poll starve the next NA. */
        Round621 *pending=c.probeSent ? &c.attempt[c.probeSent-1] : 0;
        if(!pending || !pending->nsPending || now-pending->nsTick>=1000) {
#endif
        if((c.peerNa>=1 && c.startRetry==0) || (c.startRetry<2 && now>=nextStartRetry)) {
            U rlen=0;
            if(!post64_start_session(v,&rlen)) {
                c.startRetry++;
                nextStartRetry=now+2000;
            } else nextStartRetry=now+1000;
        }
        if(c.startRetry<2 && now>=nextMuxPoll) {
            U mk=0,ml=0;
            U mr=post60_read_msg(v,now,20,&mk,&ml);
            if(mr==P60_MSG && mk==0x4300 && c.startRetry<2) {
                U rlen=0;
                if(!post64_start_session(v,&rlen)) {
                    c.startRetry++;
                    nextStartRetry=now+2000;
                }
            }
            nextMuxPoll=now+500;
        }
#ifdef NEXT621
        }
#endif
#endif
#ifdef NEXT617
        if(*cleanup || stop19(snap)) break;
#ifdef NEXT621
        /* Finish blocking control work before starting the NA timer. */
        now=GetTickCount();
        if(now-begin>=6000) break;
        if(c.peerSeen && c.probeSent<2 && now-begin>=nextProbe-begin) {
            ncm65_probe_peer(v,&c,f,localMac,localIp);
            nextProbe=now+1000;
            if(*cleanup || stop19(snap)) break;
        }
#endif
        c.inTry++;
#endif
        t=f->bulk(c.inPipe,0,0,0x380,32768,buf,0);
        U n=0;
        rc=wait65(f,t,snap,&io,cleanup,&n,200);
#ifdef NEXT617
        if(rc==6) c.inTimeout++;
        if(!rc && n>32768) rc=8;
#endif
        if(rc==6) continue;
        if(rc) { c.err=rc; break; }
        if(!n) continue;
        c.blocks++;
        ncm65_handle(v,&c,f,h,localMac,localIp,buf,n);
    }
#endif
#ifdef NEXT617
done:
    ncm617_close(v,&c,alt,buf);
#else
    LocalFree(buf);
close_out:
    if(c.outPipe) f->close(c.outPipe);
close_in:
#ifndef NEXT616
    if(c.inPipe) f->close(c.inPipe);
#endif
done:
    if(alt) {
        Rx22 io2; io2.usb=io2.os=0;
#ifdef NEXT615
        U t2=f->setAlt(h,0,0,0x100,3,0),n2=0;
#else
        U t2=f->setAlt(h,0,0,0x100,5,0),n2=0;
#endif
        wait65(f,t2,snap,&io2,cleanup,&n2,500);
    }
#endif
    c.ms=GetTickCount()-start;
#ifdef NEXT65
    s->pair.ncmOpen=c.open; s->pair.ncmBlocks=c.blocks; s->pair.ncmFrames=c.frames;
    s->pair.ncmNs=c.ns; s->pair.ncmNa=c.na; s->pair.ncmSyn=c.syn;
    s->pair.ncmMs=c.ms; s->pair.ncmErr=c.err;
#ifdef NEXT66
    s->pair.ncmMdns=c.mdns; s->pair.ncmMdnsQuery=c.mdnsQuery;
    s->pair.ncmMdnsReply=c.mdnsReply; s->pair.ncmUdpOther=c.udpOther;
    s->pair.ncmTcpOther=c.tcpOther; s->pair.ncmIcmpOther=c.icmpOther;
#endif
#ifdef NEXT67
    s->pair.ncmMdnsAirplay=c.mdnsAirplay; s->pair.ncmMdnsRaop=c.mdnsRaop;
    s->pair.ncmMdnsOtherName=c.mdnsOtherName; s->pair.ncmMdnsPtrQ=c.mdnsPtrQ;
    s->pair.ncmMdnsSrvQ=c.mdnsSrvQ; s->pair.ncmMdnsTxtQ=c.mdnsTxtQ;
    s->pair.ncmMdnsAaaaQ=c.mdnsAaaaQ; s->pair.ncmMdnsOtherQ=c.mdnsOtherQ;
#endif
#ifdef NEXT68
    s->pair.ncmMdnsServices=c.mdnsServices; s->pair.ncmMdnsCarplayCtrl=c.mdnsCarplayCtrl;
    s->pair.ncmMdnsCompanion=c.mdnsCompanion; s->pair.ncmMdnsNameLen=c.mdnsNameLen;
    s->pair.ncmMdnsNameHash=c.mdnsNameHash;
#endif
#ifdef NEXT69
    s->pair.ncmMdnsAnnounce=c.mdnsAnnounce;
#endif
#ifdef NEXT610
    s->pair.ncmPeer=c.peerSeen; s->pair.ncmProbeSent=c.probeSent;
    s->pair.ncmPeerNa=c.peerNa; s->pair.ncmEchoReply=c.echoReply;
#ifdef NEXT621
    s->pair.nsOk=c.nsOk;
    s->pair.echoOk=c.echoOk;
    s->pair.naSeen=c.naSeen;
    s->pair.echoSeen=c.echoSeen;
    s->pair.naMs=c.naMs;
    s->pair.echoMs=c.echoMs;
    s->pair.peerIpChanges=c.peerIpChanges;
    s->pair.peerMacChanges=c.peerMacChanges;
#ifdef NEXT623
    for(U oi=0;oi<8;oi++) s->pair.obs[oi]=c.obs[oi];
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
    for(U ri=0;ri<10;ri++) s->pair.rr[ri]=c.rr[ri];
#endif
#ifdef NEXT626
    for(U ri=0;ri<24;ri++) s->pair.rn[ri]=c.rn[ri];
    for(U ri=0;ri<RN626_SLOTS;ri++) {
        s->pair.rnLen[ri]=c.rnLen[ri]; s->pair.rnHash[ri]=c.rnHash[ri];
        s->pair.rnPtr[ri]=c.rnPtr[ri]; s->pair.rnPtrZ[ri]=c.rnPtrZ[ri];
        s->pair.rnSrv[ri]=c.rnSrv[ri]; s->pair.rnSrvZ[ri]=c.rnSrvZ[ri];
    }
    s->pair.rnMiss=c.rnMiss;
#endif
#ifdef NEXT627
    s->pair.ncmLinkReadyMs=c.linkReadyMs;
    s->pair.ncmFirstStartMs=c.firstStartMs;
    s->pair.ncmStartCount=c.startCount;
    s->pair.ncmFirstNsMs=c.firstNsMs;
    s->pair.ncmFirstPeerNaMs=c.firstPeerNaMs;
    s->pair.ncmSynAny=c.synAny;
    s->pair.ncmFirstSynMs=c.firstSynMs;
    s->pair.ncmFirstSynPort=c.firstSynPort;
    s->pair.ncmFirstDataMs=c.firstDataMs;
    s->pair.ncmFirstInfoMs=c.firstInfoMs;
    s->pair.ncmMuxCount=c.muxMsgCount;
    s->pair.ncmMuxOverflow=c.muxMsgOverflow;
    for(U mi=0;mi<16;mi++) {
        s->pair.ncmMuxKind[mi]=c.muxKind[mi];
        s->pair.ncmMuxLen[mi]=c.muxLen[mi];
    }
#endif
#ifdef NEXT628
    s->pair.ncmStartAgainMs=c.startAgainMs;
    s->pair.ncmFirstSynLocal=c.firstSynLocal;
    s->pair.ncmIpv4=c.ipv4;
    s->pair.ncmArp=c.arp;
    s->pair.ncmRs=c.rs;
    s->pair.ncmRa=c.ra;
    s->pair.ncmMld=c.mld;
    s->pair.ncmDhcp6=c.dhcp6;
#endif
#endif
    wipe46(c.attempt,sizeof(c.attempt));
#endif
#endif
#ifdef NEXT612
    s->pair.ncmStartRetry=c.startRetry;
#endif
#ifdef NEXT614
    s->pair.ncmTcpSynAck=c.tcpSynAck; s->pair.ncmTcpEstablished=c.tcpEstablished;
    s->pair.ncmRtspInfo=c.rtspInfo; s->pair.ncmTcpData=c.tcpData;
#endif
#ifdef NEXT616
    s->pair.ncmNextMethod=c.nextMethod; s->pair.ncmNextPath=c.nextPath; s->pair.ncmNextLen=c.nextLen;
#endif
#endif
}
