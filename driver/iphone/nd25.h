// IPv6 Neighbor Discovery on the single, measured NCM interface 5 only.
// All link-layer and IPv6 identities live in callback-local storage. No user
// input, report, registry entry or saved address can supply a destination.
typedef struct {
    B peer[16],mac[6],local[16],host[6];
#ifdef RETRY38
    U seq;
#endif
} Link25;
static int equal25(const B *a,const B *b,U n) {
    for(U i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}
static void copy25(B *to,const B *from,U n) {
    for(U i=0;i<n;i++) to[i]=from[i];
}
// Only after parse22 validated the complete block. A direct, link-local,
// checksum-correct mDNS multicast supplies the peer. Do not parse DNS names.
static int peer25(const B *p,Link25 *l) {
    static const B dst[16]={255,2,0,0,0,0,0,0,0,0,0,0,0,0,0,251};
    static const B group[6]={51,51,0,0,0,251};
    static const B prefix[8]={254,128};
    static const B zero[8]={0};
    const B *d=p+le16_21(p+10);
    U end=le16_21(d+4)-4;
    for(U i=8;i<end;i+=4) {
        const B *e=p+le16_21(d+i);
        U len=le16_21(d+i+2);
        if(len<74 || be24(e+12)!=0x86dd || (e[6]&1) ||
           !equal25(e,group,6) || equal25(e+6,zero,6)) continue;
        const B *ip=e+14,*u=ip+40;
        U n=be24(ip+4);
        if(ip[0]>>4!=6 || ip[6]!=17 || ip[7]!=255 || n<20 || n>len-54 ||
           !equal25(ip+8,prefix,8) || equal25(ip+16,zero,8) || !equal25(ip+24,dst,16) ||
           be24(u+2)!=5353 || be24(u+4)!=n || !be24(u+6) || !checksum24(ip,u,n,17)) continue;
        copy25(l->peer,ip+8,16); copy25(l->mac,e+6,6);
        return 1;
    }
    return 0;
}
static U make25(B *p,const Link25 *l,U query) {
    // NTB16: NTH 0..11, NDP 12..27, Ethernet at 30, IPv6 aligned at 44.
    static const B head[28]={78,67,77,72,12,0,0,0,0,0,12,0,
        78,67,77,48,16,0,0,0,30,0,0,0,0,0,0,0};
    U len=query?116:108;
    for(U i=0;i<len;i++) p[i]=0;
    copy25(p,head,28); p[6]=query; p[8]=len; p[22]=len-30;
    B *e=p+30,*ip=e+14,*q=ip+40;
    const B *target=query?l->peer:l->local;
    e[0]=e[1]=51; e[2]=255; copy25(e+3,target+13,3); copy25(e+6,l->host,6);
    e[12]=0x86; e[13]=0xdd;
    ip[0]=0x60; ip[5]=query?32:24; ip[6]=58; ip[7]=255;
    if(query) copy25(ip+8,l->local,16);
    ip[24]=255; ip[25]=2; ip[35]=1; ip[36]=255; copy25(ip+37,target+13,3);
    q[0]=135; copy25(q+8,target,16);
    if(query) { q[24]=1; q[25]=1; copy25(q+26,l->host,6); }
    U sum=58+ip[5];
    for(U i=8;i<40+ip[5];i+=2) sum+=be24(ip+i);
    while(sum>>16) sum=(sum&65535)+(sum>>16);
    q[2]=(B)(~sum>>8); q[3]=(B)~sum;
    return len;
}
// During DAD, fail closed on evidence of our tentative address in use.
// For the actual reply, require a solicited unicast NA with the observed
// peer's target address, source MAC and target link-layer option.
static U response25(const B *p,const Link25 *l,U query,Nd25 *r) {
    const B *d=p+le16_21(p+10);
    U end=le16_21(d+4)-4;
    for(U i=8;i<end;i+=4) {
        const B *e=p+le16_21(d+i);
        U length=le16_21(d+i+2);
        if(length<54 || be24(e+12)!=0x86dd) continue;
        const B *ip=e+14;
        U n=be24(ip+4);
        if(ip[0]>>4!=6 || n>length-54) continue;
        if(equal25(ip+8,l->local,16)) return 15;
        const B *q=ip+40;
        U type=ip[6];
        for(U j=0;j<4 && (type==0 || type==60) && n>=8;j++) {
            U used=(q[1]+1u)*8;
            if(used>n) break;
            type=q[0]; n-=used; q+=used;
        }
        if(type!=58 || n<24 || ip[7]!=255 || q[1] || (q[0]!=135 && q[0]!=136) ||
           !checksum24(ip,q,n,58)) continue;
        if(equal25(q+8,l->local,16)) return 15;
        if(!query || q[0]!=136) continue;
        r->na++;
        if(!(q[4]&64) || !equal25(ip+8,l->peer,16) || !equal25(ip+24,l->local,16) ||
           !equal25(q+8,l->peer,16) || !equal25(e,l->host,6) || !equal25(e+6,l->mac,6)) continue;
        U ok=0;
        for(U j=24;j<n;) {
            if(n-j<2 || !q[j+1] || 8u*q[j+1]>n-j) { ok=0; break; }
            if(q[j]==2) {
                if(ok || q[j+1]!=1 || !equal25(q+j+2,l->mac,6)) { ok=0; break; }
                ok=1;
            }
            j+=8u*q[j+1];
        }
        if(ok) return 1;
    }
    return 0;
}
static U exchange25(const Host19 *f,U out,U in,Snapshot *s,B *p,U *cleanup,
                    Link25 *l,U query,Nd25 *r) {
    if(stop19(s) || *cleanup) return 9;
    Rx22 io;
    io.usb=io.os=0;
    r->stage=query?4:2;
    U n=make25(p,l,query),bytes=0;
#ifdef RETRY38
    p[6]=(B)(l->seq++);
    if(query) r->nsSent++;
#endif
    U t=f->bulk(out,0,0,0x100,n,p,0);
    U rc=wait22(f,t,s,&io,cleanup,5,&bytes);
    if(query) r->nsBytes=bytes; else r->dadBytes=bytes;
    if(rc) { r->usb=io.usb; r->os=io.os; return rc; }
    if(bytes!=n) return 8;
    r->stage=query?5:3;
    U begin=GetTickCount();
    for(U j=0;j<12;j++) {
        if(stop19(s) || *cleanup) return 9;
        if(GetTickCount()-begin>=(query?2000u:1000u)) return query?6:0;
        t=f->bulk(in,0,0,0x380,32768,p,0);
        bytes=0;
        rc=wait22(f,t,s,&io,cleanup,5,&bytes);
        if(rc==6 && !query && !*cleanup && GetTickCount()-begin>=1000 && !stop19(s)) return 0;
        if(rc) { r->usb=io.usb; r->os=io.os; return rc; }
        if(parse22(p,bytes,&io)!=1) return 10;
        r->rxBlocks++;
#ifdef RETRY38
        if(query) r->nsBlocks++;
#endif
        rc=response25(p,l,query,r);
        if(rc) return rc;
    }
    return 16;
}
#ifdef ASK30
#include "ask30.h"
#endif
static void neighbor25(const Host19 *f,U h,U in,const B *outEp,Snapshot *s,
                       B *buf,U *cleanup,Link25 *l,Nd25 *r) {
    if(stop19(s) || *cleanup || outEp[2]!=6) return;
    U begin=GetTickCount();
    r->peer=1;
#ifdef RETRY38
    l->seq=0;
#endif
    l->host[0]=2; l->host[1]=0xce;
    for(U i=0;i<4;i++) l->host[i+2]=(B)(begin>>(8*i));
    for(U i=0;i<16;i++) l->local[i]=0;
    l->local[0]=254; l->local[1]=128;
    l->local[9]=0xce; l->local[10]=l->host[2]; l->local[11]=255; l->local[12]=254;
    copy25(l->local+13,l->host+3,3);
    if(equal25(l->mac,l->host,6) || equal25(l->local,l->peer,16)) { r->result=15; return; }
    r->stage=1;
    U out=f->open(h,outEp);
    if(!out) { r->os=GetLastError(); r->result=12; return; }
    r->opened=1;
    U rc=exchange25(f,out,in,s,buf,cleanup,l,0,r);
    if(!rc) {
        rc=exchange25(f,out,in,s,buf,cleanup,l,1,r);
#ifdef RETRY38
        if(rc==6 && !*cleanup && !stop19(s))
            rc=exchange25(f,out,in,s,buf,cleanup,l,1,r);
#endif
        if(rc==1) {
            r->matched=1;
#ifdef ASK30
            r->tail=ask30(f,out,in,s,buf,cleanup,l,r);
#endif
        }
    }
    r->result=rc;
    if(!f->close(out)) *cleanup|=16;
    r->ms=GetTickCount()-begin;
}
