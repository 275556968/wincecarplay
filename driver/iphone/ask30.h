// Fixed link-local multicast only. Reuse the bounded record parser.
#define RECORD27
#include "dns26.h"
#undef RECORD27
#ifdef SPLIT33
static U make33(B *p,const Link25 *l,U control) {
    static const B target[]="\015_carplay-ctrl\004_tcp\005local\000\000\014\000\001";
    static const B reference[]="\010_remoted\004_tcp\005local\000\000\014\000\001";
    const B *questions=control?reference:target;
    U n=19+(control?sizeof(reference):sizeof(target)),len=84+n;
#else
static U make30(B *p,const Link25 *l) {
    static const B questions[]=
        "\015_carplay-ctrl\004_tcp\005local\000\000\014\000\001"
        "\010_carplay\004_tcp\005local\000\000\014\000\001"
        "\010_airplay\004_tcp\005local\000\000\014\000\001"
        "\010_remoted\004_tcp\005local\000\000\014\000\001";
    U n=20+sizeof(questions)-1,len=84+n;
    _Static_assert(104+sizeof(questions)<256,"single byte lengths");
#endif
    make25(p,l,1);
    p[6]=2; p[8]=len; p[22]=len-30;
    B *e=p+30,*ip=e+14,*u=ip+40;
    e[2]=e[3]=e[4]=0; e[5]=251;
    ip[5]=n; ip[6]=17;
    for(U i=26;i<40+n;i++) ip[i]=0;
    ip[39]=251;
    u[0]=u[2]=20; u[1]=u[3]=233; u[5]=n; u[13]=4;
    copy25(u+20,questions,n-20);
#ifdef DIRECT31
    u[0]=0xc0; u[1]=0x31;
    u[8]=l->host[4]|1; u[9]=l->host[5];
#endif
#ifdef SPLIT33
#ifdef ORDER34
    control^=1; // Sequence and transaction IDs follow transmission order.
#endif
    p[6]=2+control;
    u[13]=1;
    u[9]^=control;
#endif
    U sum=n+17;
    for(U i=8;i<40+n;i+=2) sum+=(i+1<40+n)?be24(ip+i):((U)ip[i]<<8);
    while(sum>>16) sum=(sum&65535)+(sum>>16);
    if(sum!=65535) sum=65535-sum;
    u[6]=sum>>8; u[7]=sum;
    return len;
}
#if defined(DIRECT31) && !defined(SPLIT33)
static int questions31(const B *q,U n,const Link25 *l) {
    if(n<12 || be24(q)!=(((U)(l->host[4]|1)<<8)|l->host[5]) ||
       !(q[2]&128) || be24(q+4)!=4 || !be24(q+6)) return 0;
    U at=12,budget=512,mask=0;
    for(U j=0;j<4;j++) {
        U bit;
        if(!name26(q,n,&at,&bit,&budget) || at+4>n || be24(q+at)!=12 || be24(q+at+2)!=1) return 0;
        mask|=bit; at+=4;
    }
    return mask==23;
}
#endif
#if defined(DETAIL32) && !defined(SPLIT33)
// Keep relaxed observations separate from strict replies. Never store identifiers.
static void detail32(const B *e,const B *ip,const B *u,U n,const Link25 *l,Nd25 *r) {
    const B *q=u+8;
    U len=n-8,qd=be24(q+4),an=be24(q+6),at=12,budget=512,mask=0;
    U flags=(!equal25(ip+24,l->local,16)?1:0) | (!equal25(e,l->host,6)?2:0) |
        (be24(u+2)!=0xc031?4:0) | (be24(q)!=(((U)(l->host[4]|1)<<8)|l->host[5])?8:0) |
        (!(q[2]&128)?16:0) | (qd!=4?32:0) | (!an?64:0);
    for(U i=0;i<qd && i<4;i++) {
        U bit;
        if(!name26(q,len,&at,&bit,&budget) || at+4>len || be24(q+at)!=12 ||
           be24(q+at+2)!=1) { flags|=128; break; }
        mask|=bit; at+=4;
    }
    if(mask!=23) flags|=256;
    if(!r->unmatched) { r->mismatch=flags; r->qd=qd; r->an=an; r->echo=mask; }
    if(!(flags&31) && an) {
        Dns26 d;
        d.queries=d.replies=d.rejected=d.questions=d.queryRR=d.responseRR=0;
        d.goodbye=d.srv=d.qTypes=d.probeTypes=d.replyTypes=0;
        if(dns26(q,len,&d)) {
            r->partial++; r->types|=d.responseRR; r->services|=d.srv;
        } else r->invalid++;
    }
}
#endif
#ifdef RETRY38
// Record mismatch diagnostics for unexpected SPLIT33/ORDER34 unicast replies.
static void detail38(const B *e,const B *ip,const B *u,U n,const Link25 *l,Nd25 *r) {
    const B *q=u+8;
    U len=n-8,qd=be24(q+4),an=be24(q+6),at=12,budget=128,mask=0;
    U expTx=(((U)(l->host[4]|1)<<8)|l->host[5])^(r->asked?1u:0u);
    U expBit=r->asked?1u:16u;
    U flags=(!equal25(ip+24,l->local,16)?1:0) | (!equal25(e,l->host,6)?2:0) |
        (be24(u+2)!=0xc031?4:0) | (be24(q)!=expTx?8:0) |
        (!(q[2]&128)?16:0) | (qd!=1?32:0) | (!an?64:0);
    if(qd<1 || !name26(q,len,&at,&mask,&budget) || at+4>len || be24(q+at)!=12 ||
       be24(q+at+2)!=1) flags|=128;
    if(mask!=expBit) flags|=256;
    if(!r->unmatched) { r->mismatch=flags; r->qd=qd; r->an=an; r->echo=mask; }
    if(!(flags&31) && an) {
        Dns26 d;
        d.queries=d.replies=d.rejected=d.questions=d.queryRR=d.responseRR=0;
        d.goodbye=d.srv=d.qTypes=d.probeTypes=d.replyTypes=0;
        if(dns26(q,len,&d)) {
            r->partial++; r->types|=d.responseRR; r->services|=d.srv;
        } else r->invalid++;
    }
}
#endif
static void parse30(const B *p,const Link25 *l,Nd25 *r) {
    Dns26 *dns=&r->dns;
    static const B dst[16]={255,2,0,0,0,0,0,0,0,0,0,0,0,0,0,251};
    const B *d=p+le16_21(p+10);
    for(U i=8;i+4<le16_21(d+4);i+=4) {
        const B *e=p+le16_21(d+i);
        U len=le16_21(d+i+2);
        if(len<74 || be24(e+12)!=0x86dd || !equal25(e+6,l->mac,6)) continue;
        const B *ip=e+14,*u=ip+40;
        U n=be24(ip+4);
#ifdef DIRECT31
        if(ip[0]>>4!=6 || ip[7]!=255 || n>len-54 || !equal25(ip+8,l->peer,16)) continue;
        if(ip[6]==58 && n>=24 && u[0]==135 && !u[1] && equal25(u+8,l->local,16) &&
           checksum24(ip,u,n,58)) { r->neighbor++; continue; }
        if(ip[6]!=17 || n<20 || be24(u)!=5353 || be24(u+4)!=n ||
           !be24(u+6) || !checksum24(ip,u,n,17)) continue;
        if(equal25(ip+24,dst,16) && be24(u+2)==5353) {
            r->group++;
#ifdef RETRY38
            Dns26 m;
            m.queries=m.replies=m.rejected=m.questions=m.queryRR=m.responseRR=0;
            m.goodbye=m.srv=m.qTypes=m.probeTypes=m.replyTypes=0;
            if(dns26(u+8,n-8,&m)) { r->types|=m.responseRR; r->services|=m.srv; }
#endif
            continue;
        }
#ifdef SPLIT33
        if(!equal25(ip+24,l->local,16) || !equal25(e,l->host,6) || be24(u+2)!=0xc031) {
#ifdef RETRY38
            detail38(e,ip,u,n,l,r);
#endif
            r->unmatched++; continue;
        }
        const B *q=u+8;
        U control=be24(q)^(((U)(l->host[4]|1)<<8)|l->host[5]);
        if(control>1) {
#ifdef RETRY38
            detail38(e,ip,u,n,l,r);
#endif
            r->wrongID++; r->unmatched++; continue;
        }
#ifdef ORDER34
        control^=1;
        if(!control && !r->asked) {
#ifdef RETRY38
            detail38(e,ip,u,n,l,r);
#endif
            r->unmatched++; continue;
        }
#endif
        U at=12,bit,budget=128;
        if(!(q[2]&128) || be24(q+4)!=1 || !be24(q+6) ||
           !name26(q,n-8,&at,&bit,&budget) || bit!=(control?16u:1u) ||
           at+4>n-8 || be24(q+at)!=12 || be24(q+at+2)!=1) {
#ifdef RETRY38
            detail38(e,ip,u,n,l,r);
#endif
            r->wrongQuestion++; r->unmatched++; continue;
        }
        dns=control?&r->control:&r->dns;
#else
        if(!equal25(ip+24,l->local,16) || !equal25(e,l->host,6) || be24(u+2)!=0xc031 ||
           !questions31(u+8,n-8,l)) {
#ifdef DETAIL32
            detail32(e,ip,u,n,l,r);
#endif
            r->unmatched++; continue;
        }
#endif
#else
        if(ip[0]>>4!=6 || ip[6]!=17 || ip[7]!=255 || n<20 || n>len-54 ||
           !equal25(ip+8,l->peer,16) || !equal25(ip+24,dst,16) ||
           be24(u)!=5353 || be24(u+2)!=5353 || be24(u+4)!=n || !be24(u+6) ||
           !checksum24(ip,u,n,17)) continue;
#endif
        if(!dns26(u+8,n-8,dns)) dns->rejected++;
    }
}
static U ask30(const Host19 *f,U out,U in,Snapshot *s,B *p,U *cleanup,Link25 *l,Nd25 *r) {
    if(stop19(s)||*cleanup) return 9;
    Rx22 io;
#ifdef SPLIT33
    U rc,bytes=0;
    for(U step=0;step<2;step++) {
#ifdef ORDER34
        U k=1-step;
#else
        U k=step;
#endif
        if(stop19(s)||*cleanup) return 9;
        U n=make33(p,l,k);
#ifdef RETRY38
        p[6]=(B)(l->seq++);
#endif
        bytes=0;
        rc=wait22(f,f->bulk(out,0,0,0x100,n,p,0),s,&io,cleanup,5,&bytes);
        if(k) r->controlBytes=bytes; else r->asked=bytes;
        if(rc) return rc;
        if(bytes!=n) return 8;
#ifdef ORDER34
        if(k) {
            U begin=GetTickCount();
            while(r->controlBlocks<8 && GetTickCount()-begin<2400) {
                if(stop19(s)||*cleanup) return 9;
                rc=wait22(f,f->bulk(in,0,0,0x380,32768,p,0),s,&io,cleanup,5,&bytes);
                r->controlMs=GetTickCount()-begin;
#ifdef RETRY38
                if(rc==6 && !*cleanup && !stop19(s) && r->controlMs<2400) continue;
#endif
                if(rc) return rc;
                if(parse22(p,bytes,&io)!=1) return 10;
                r->controlBlocks++;
                parse30(p,l,r);
                if(r->control.responseRR&16) { r->ready=1; break; }
            }
            if(!r->ready) return 6;
        }
#endif
    }
#else
    U n=make30(p,l),bytes=0;
    U rc=wait22(f,f->bulk(out,0,0,0x100,n,p,0),s,&io,cleanup,5,&bytes);
    r->asked=bytes;
    if(rc) return rc;
    if(bytes!=n) return 8;
#endif
    U start=GetTickCount();
#ifdef RETRY38
    U lastRc=0;
    for(U i=0;i<12 && GetTickCount()-start<2400;i++) {
        if(stop19(s)||*cleanup) return 9;
        rc=wait22(f,f->bulk(in,0,0,0x380,32768,p,0),s,&io,cleanup,5,&bytes);
        lastRc=rc;
        if(rc==6 && !*cleanup && !stop19(s) && GetTickCount()-start<2400) continue;
        if(rc) return rc;
        if(parse22(p,bytes,&io)!=1) return 10;
        r->received++;
        parse30(p,l,r);
        if(r->dns.responseRR&1) return 0;
    }
    return lastRc;
#else
    for(U i=0;i<12 && GetTickCount()-start<2400;i++) {
        if(stop19(s)||*cleanup) return 9;
        rc=wait22(f,f->bulk(in,0,0,0x380,32768,p,0),s,&io,cleanup,5,&bytes);
        if(rc) return rc;
        if(parse22(p,bytes,&io)!=1) return 10;
        r->received++;
        parse30(p,l,r);
    }
    return 0;
#endif
}
