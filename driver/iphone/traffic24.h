// Single USB link. Aggregate counters only. No addresses, packet contents,
// device names or payloads cross the shared memory boundary. 6.30 records
// the first SYN destination port, its address class and elapsed time only.
static U be24(const B *p) { return ((U)p[0]<<8)|p[1]; }
static int checksum24(const B *ip,const B *body,U n,U proto) {
    U sum=n+proto;
    for(U i=8;i<40;i+=2) sum+=be24(ip+i);
    while(n>=2) { sum+=be24(body); body+=2; n-=2; }
    if(n) sum+=(U)*body<<8;
    while(sum>>16) sum=(sum&65535)+(sum>>16);
    return sum==65535;
}
#ifdef DNS26
#include "dns26.h"
#endif
static void classify24(const B *ip,U len,Traffic24 *v) {
    if(len<40 || ip[0]>>4!=6 || be24(ip+4)>len-40) { v->shortIP++; return; }
    U n=be24(ip+4),proto=ip[6],zero=1,link=ip[8]==254 && (ip[9]&192)==128;
    for(U j=8;j<24;j++) if(ip[j]) zero=0;
    v->ip6++;
    if(zero) v->zeroSrc++;
    if(link) v->linkSrc++;
    if(ip[24]==255) v->multi++;
    const B *q=ip+40;
    // Only skip bounded Hop-by-Hop and Destination Options. Do not guess
    // a pseudo-header for a Routing header or process fragment contents.
    for(U depth=0;proto==0 || proto==60;depth++) {
        if(depth>=4 || n<8) { v->badBody++; return; }
        U bytes=8u*(1+q[1]);
        if(bytes>n) { v->badBody++; return; }
        if(!depth) v->ext++;
        proto=q[0]; q+=bytes; n-=bytes;
    }
    if(proto==44) { v->fragment++; return; }
    if(proto!=58 && proto!=17 && proto!=6) { v->other++; return; }
    if((proto==58 && n<8) || (proto==17 && (n<8 || be24(q+4)!=n)) ||
       (proto==6 && (n<20 || q[12]<80 || 4u*(q[12]>>4)>n))) {
        v->badBody++; return;
    }
    if((proto==17 && !be24(q+6)) || !checksum24(ip,q,n,proto)) {
        v->badSum++; return;
    }
    v->checked++;
    if(link) v->linkOK++;
    if(proto==6) {
        v->tcp++;
#ifdef PASSIVE630
        // Match the 6.28 SYN definition (SYN set, ACK/RST clear). fe80::2
        // is a historical reference only. This receiver claims no address.
        if((q[13]&0x16)==2) {
            U ref=ip[24]==0xfe && ip[25]==0x80 && ip[39]==2;
            for(U i=26;i<39;i++) if(ip[i]) ref=0;
            U port=be24(q+2);
            if(!v->synTotal) {
                v->firstSynPort=port; v->firstSynRef=ref?1:2;
                v->firstSynMs=v->lastMs;
            }
            v->synTotal++;
            if(ref) v->synRef++;
            if(port==7000) {
                v->synPort7000++;
                if(ref) v->synRef7000++;
            }
        }
#endif
        return;
    }
    if(proto==17) {
        v->udp++;
        U src=be24(q),dst=be24(q+2);
        if(src==5353 || dst==5353) {
            v->mdns++;
#ifdef DNS26
            if(!dns26(q+8,n-8,&v->dns)) v->dns.rejected++;
#endif
        }
        if((src==546 && dst==547) || (src==547 && dst==546)) v->dhcp++;
        return;
    }
    v->icmp++;
    U kind=q[0];
    if(q[1]) return;
    if(kind==130 || kind==131 || kind==132 || kind==143) { v->mld++; return; }
    if(ip[7]!=255) return;
    if(kind==133) v->rs++;
    if(kind==134 && n>=16) v->ra++;
    if(kind==135 && n>=24) { v->ns++; if(zero) v->dad++; }
    if(kind==136 && n>=24) v->na++;
}
// Called only after full NTH16, NDP16 and all datagram spans passed parse22.
// Use the same immutable local USB allocation, never a pointer from the map.
static void inspect24(const B *p,U bytes,Traffic24 *v,U elapsed) {
    const B *d=p+le16_21(p+10);
    U end=le16_21(d+4)-4;
    if(!v->blocks) v->firstMs=elapsed;
    v->lastMs=elapsed;
    v->bytes+=bytes;
    v->blocks++;
    for(U i=8;i<end;i+=4) {
        const B *frame=p+le16_21(d+i);
        U len=le16_21(d+i+2);
        v->frames++;
        if(be24(frame+12)==0x86dd) classify24(frame+14,len-14,v);
#ifdef PASSIVE630
        else if(be24(frame+12)==0x0800) v->ipv4++;
        else if(be24(frame+12)==0x0806) v->arp++;
#endif
    }
}
#ifdef PASSIVE630
// One receive at a time, including before the first valid block. A timeout
// can be retried only after successful cancellation and transfer retirement.
static U observe630(const Host19 *f,U pipe,Snapshot *s,B *buf,U *cleanup,
                    Traffic24 *v,U begin,Rx22 *first) {
    U rc=0;
    for(;;) {
        v->elapsed=GetTickCount()-begin;
        if(stop19(s)) { rc=9; break; }
        if(v->elapsed>=30000) { v->tail=13; break; }
        if(v->tries>=2048) { v->tail=14; break; }
        Rx22 extra;
        Rx22 *r=v->blocks?&extra:first;
        r->usb=r->os=0;
        U received=0;
        v->tries++;
        U t=f->bulk(pipe,0,0,0x380,32768,buf,0);
        rc=wait22(f,t,s,r,cleanup,5,&received);
        if(rc==6) v->timeouts++;
        if(rc==6 && !*cleanup) { rc=0; continue; }
        if(rc || *cleanup) {
            v->tailUsb=r->usb; v->tailOs=r->os;
            break;
        }
        r->ntb=parse22(buf,received,r);
        if(r->ntb!=1) { v->layout=r->ntb; rc=10; break; }
        inspect24(buf,received,v,GetTickCount()-begin);
    }
    v->elapsed=GetTickCount()-begin;
    if(rc) v->tail=rc;
    return rc?rc:(v->blocks?0:6);
}
#else
// Keep the first transfer's report intact. Further reads reuse the same
// 32 KiB buffer only after the preceding transfer was successfully released.
#ifdef ND25
#include "nd25.h"
static int more24(const Host19 *f,U pipe,Snapshot *s,B *buf,U *cleanup,
                  Traffic24 *v,U begin,Link25 *link) {
#else
static void more24(const Host19 *f,U pipe,Snapshot *s,B *buf,U *cleanup,
                   Traffic24 *v,U begin) {
#endif
    for(U j=1;j<12;j++) {
        if(stop19(s)) { v->tail=9; break; }
        if(GetTickCount()-begin>=2400) { v->tail=13; break; }
        Rx22 extra;
        extra.usb=extra.os=0;
        U t=f->bulk(pipe,0,0,0x380,32768,buf,0);
        U received=0;
        U rc=wait22(f,t,s,&extra,cleanup,5,&received);
        if(rc) {
            v->tail=rc; v->tailUsb=extra.usb; v->tailOs=extra.os;
            break;
        }
        U layout=parse22(buf,received,&extra);
        if(layout!=1) { v->layout=layout; v->tail=10; break; }
        inspect24(buf,received,v,GetTickCount()-begin);
#ifdef ND25
        if(peer25(buf,link)) return 1;
#endif
        if(j==11) v->tail=14;
    }
#ifdef ND25
    return 0;
#endif
}
#endif
