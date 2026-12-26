#pragma once
/* Count response frames, never retain instance labels or TXT values. */
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
#define RECS624 1
#endif
#ifdef NEXT626
#ifndef RN626_SLOTS
#define RN626_SLOTS 8
#endif
#endif
static U word623(const B *p) { return ((U)p[0]<<8)|p[1]; }

static U name623(const B *d,U n,U *at,U *mask) {
    U p=*at,end=0,hops=0,len=1,a=0,b=0,c=0;
    while(p<n) {
        U k=d[p++];
        if(!k) {
            *at=end?end:p;
            *mask=(b==16 && c==32)?a&15:0;
            return 1;
        }
        if(k>=192) {
            if(p>=n || ++hops>16) return 0;
            U next=((k&63)<<8)|d[p++];
            if(next<12 || next>=p-2) return 0;
            if(!end) end=p;
            p=next;
            continue;
        }
        if(k>63 || p+k>n || (len+=k+1)>255) return 0;
        char label[64];
        for(U i=0;i<k;i++) {
            B x=d[p++];
            label[i]=!x?'?':(x>='A' && x<='Z'?x+32:x);
        }
        label[k]=0;
        a=b; b=c;
        c=dn65_streq(label,"_airplay")?1:dn65_streq(label,"_raop")?2:
          dn65_streq(label,"_carplay-ctrl")?4:dn65_streq(label,"_companion-link")?8:
          dn65_streq(label,"_tcp")?16:dn65_streq(label,"local")?32:0;
    }
    return 0;
}

#ifdef NEXT626
/* Same validation as name623, also decoding to a lowercase dotted name in a
   256-byte caller buffer. The decoded text is only classified or hashed and
   never written to a report. */
static U name626(const B *d,U n,U *at,U *mask,char *out,U *olen) {
    U p=*at,end=0,hops=0,len=1,a=0,b=0,c=0,o=0;
    while(p<n) {
        U k=d[p++];
        if(!k) {
            *at=end?end:p;
            *mask=(b==16 && c==32)?a&15:0;
            if(out) { out[o]=0; *olen=o; }
            return 1;
        }
        if(k>=192) {
            if(p>=n || ++hops>16) return 0;
            U next=((k&63)<<8)|d[p++];
            if(next<12 || next>=p-2) return 0;
            if(!end) end=p;
            p=next;
            continue;
        }
        if(k>63 || p+k>n || (len+=k+1)>255) return 0;
        char label[64];
        if(out && o) { if(o>=255) return 0; out[o++]='.'; }
        for(U i=0;i<k;i++) {
            B x=d[p++];
            char ch=!x?'?':(x>='A' && x<='Z'?x+32:x);
            label[i]=ch;
            if(out) { if(o>=255) return 0; out[o++]=ch; }
        }
        label[k]=0;
        a=b; b=c;
        c=dn65_streq(label,"_airplay")?1:dn65_streq(label,"_raop")?2:
          dn65_streq(label,"_carplay-ctrl")?4:dn65_streq(label,"_companion-link")?8:
          dn65_streq(label,"_tcp")?16:dn65_streq(label,"local")?32:0;
    }
    return 0;
}

/* Name classes: 0 _airplay, 1 _raop, 2 _carplay-ctrl, 3 _companion-link,
   4 _services._dns-sd._udp, 5 other. Exact type name or one with an instance
   prefix ("X._airplay._tcp.local"). */
static U rn626_class(const char *s,U len) {
    static const char *const suffix[5]={
        "_airplay._tcp.local","_raop._tcp.local","_carplay-ctrl._tcp.local",
        "_companion-link._tcp.local","_services._dns-sd._udp.local"};
    for(U c=0;c<5;c++) {
        const char *t=suffix[c]; U n=0;
        while(t[n]) n++;
        if(len==n) {
            U i=0;
            while(i<n && s[i]==t[i]) i++;
            if(i==n) return c;
        } else if(len>n && s[len-n-1]=='.') {
            U i=0;
            while(i<n && s[len-n+i]==t[i]) i++;
            if(i==n) return c;
        }
    }
    return 5;
}

/* FNV-1a, same parameters as dn65_hash over the lowercase dotted name. */
static U rn626_hash(const char *s,U n) {
    U h=2166136261u;
    for(U i=0;i<n;i++) { h^=(B)s[i]; h*=16777619u; }
    return h;
}
#endif

#ifdef RECS624
typedef struct {
    U a,aaaa,ptr,srv,txt,other,zero,zeroService,addressOnly,empty;
#ifdef NEXT626
    /* rn: PTR live [0..5], PTR zero TTL [6..11], SRV live [12..17], SRV zero
       TTL [18..23], class order as in rn626_class. rno slots store length and
       hash only for class 5 names. */
    U rn[24],rnLen[RN626_SLOTS],rnHash[RN626_SLOTS];
    U rnPtr[RN626_SLOTS],rnPtrZ[RN626_SLOTS],rnSrv[RN626_SLOTS],rnSrvZ[RN626_SLOTS];
    U rnMiss;
#endif
} Records624;

static void add624(Records624 *out,const Records624 *in) {
    out->a+=in->a; out->aaaa+=in->aaaa;
    out->ptr+=in->ptr; out->srv+=in->srv;
    out->txt+=in->txt; out->other+=in->other;
    out->zero+=in->zero; out->zeroService+=in->zeroService;
    out->addressOnly+=in->addressOnly; out->empty+=in->empty;
#ifdef NEXT626
    for(U i=0;i<24;i++) out->rn[i]+=in->rn[i];
    for(U i=0;i<RN626_SLOTS;i++) {
        if(!(in->rnPtr[i]|in->rnPtrZ[i]|in->rnSrv[i]|in->rnSrvZ[i])) continue;
        U j=0;
        for(;j<RN626_SLOTS;j++)
            if((out->rnPtr[j]|out->rnPtrZ[j]|out->rnSrv[j]|out->rnSrvZ[j]) &&
               out->rnLen[j]==in->rnLen[i] && out->rnHash[j]==in->rnHash[i]) break;
        if(j==RN626_SLOTS)
            for(j=0;j<RN626_SLOTS;j++)
                if(!(out->rnPtr[j]|out->rnPtrZ[j]|out->rnSrv[j]|out->rnSrvZ[j])) break;
        if(j==RN626_SLOTS) out->rnMiss+=in->rnPtr[i]+in->rnPtrZ[i]+in->rnSrv[i]+in->rnSrvZ[i];
        else {
            out->rnLen[j]=in->rnLen[i]; out->rnHash[j]=in->rnHash[i];
            out->rnPtr[j]+=in->rnPtr[i]; out->rnPtrZ[j]+=in->rnPtrZ[i];
            out->rnSrv[j]+=in->rnSrv[i]; out->rnSrvZ[j]+=in->rnSrvZ[i];
        }
    }
    out->rnMiss+=in->rnMiss;
#endif
}

static U records624(const B *d,U n,U *bits,Records624 *out) {
    Records624 counts={0};
    U services=0;
#ifdef NEXT626
    char onm[256],tnm[256]; U onl=0,tnl=0;
#endif
    if(n<12 || !(d[2]&128)) return 0;
#else
static U records623(const B *d,U n,U *bits) {
#endif
    U q=word623(d+4),r=word623(d+6)+word623(d+8)+word623(d+10),p=12,m=0;
    if(q+r>128 || (d[2]&0x7a) || (d[3]&15)) return 0;
    while(q--) {
        if(!name623(d,n,&p,&m) || p+4>n) return 0;
        p+=4;
    }
    while(r--) {
#ifdef NEXT626
        if(!name626(d,n,&p,&m,onm,&onl) || p+10>n) return 0;
#else
        if(!name623(d,n,&p,&m) || p+10>n) return 0;
#endif
        U t=word623(d+p),live=(word623(d+p+2)&32767)==1 && ncm65_get32(d+p+4);
#ifdef RECS624
        U internet=(word623(d+p+2)&32767)==1;
        U zeroTTL=!ncm65_get32(d+p+4);
#endif
        U end=p+10+word623(d+p+8);
        p+=10;
        if(end>n) return 0;
        if(t==12 || t==33) {
            U target=0;
            if(t==33) p+=6;
#ifdef NEXT626
            if(p>=end || !name626(d,n,&p,&target,tnm,&tnl) || p!=end) return 0;
#else
            if(p>=end || !name623(d,n,&p,&target) || p!=end) return 0;
#endif
#ifdef RECS624
            if(live) services|=(t==12?target:m);
#else
            if(live) *bits|=(t==12?target:m);
#endif
        }
#ifdef RECS624
        /* Count wire records, not distinct services. OPT uses the TTL field for flags. */
        if(internet && t!=41 && zeroTTL) {
            counts.zero++;
            if(t==12 || t==33) counts.zeroService++;
        }
        if(!internet) counts.other++;
        else if(t==1 && end-p==4) counts.a++;
        else if(t==28 && end-p==16) counts.aaaa++;
        else if(t==12) counts.ptr++;
        else if(t==33) counts.srv++;
        else if(t==16) counts.txt++;
        else counts.other++;
#ifdef NEXT626
        if(internet && (t==12 || t==33)) {
            const char *nm=(t==12)?tnm:onm;
            U nl_=(t==12)?tnl:onl;
            U cls=rn626_class(nm,nl_);
            counts.rn[(t==12?0:12)+(zeroTTL?6:0)+cls]++;
            if(cls==5) {
                U h=rn626_hash(nm,nl_),si=0;
                for(;si<RN626_SLOTS;si++)
                    if((counts.rnPtr[si]|counts.rnPtrZ[si]|counts.rnSrv[si]|counts.rnSrvZ[si]) &&
                       counts.rnLen[si]==nl_ && counts.rnHash[si]==h) break;
                if(si==RN626_SLOTS)
                    for(si=0;si<RN626_SLOTS;si++)
                        if(!(counts.rnPtr[si]|counts.rnPtrZ[si]|counts.rnSrv[si]|counts.rnSrvZ[si])) {
                            counts.rnLen[si]=nl_; counts.rnHash[si]=h; break;
                        }
                if(si==RN626_SLOTS) counts.rnMiss++;
                else if(t==12) { if(zeroTTL) counts.rnPtrZ[si]++; else counts.rnPtr[si]++; }
                else { if(zeroTTL) counts.rnSrvZ[si]++; else counts.rnSrv[si]++; }
            }
        }
#endif
#endif
        p=end;
    }
#ifdef RECS624
    if(p!=n) return 0;
    if(!(counts.ptr || counts.srv || counts.txt || counts.other)) {
        if(counts.a || counts.aaaa) counts.addressOnly=1;
        else counts.empty=1;
    }
    add624(out,&counts);
    *bits|=services;
#endif
    return p==n;
}

#ifndef MDNS_PARSER_ONLY
static void observe623(Ncm65 *c,const B *e,const B *ip,U plen,const B *mac,const B *local) {
#ifdef RECS624
    Records624 r={0};
#endif
    const B *u=ip+40;
    U sameMac=!memcmp(e+6,mac,6),sameIp=!memcmp(ip+8,local,16),bits=0;
    if(sameMac && sameIp) { c->obs[0]++; return; }
    if(sameMac || sameIp || ip[8]!=0xfe || (ip[9]&192)!=128 || (e[6]&1)) {
        c->obs[1]++; return;
    }
    if(word623(u)!=5353 || word623(u+4)!=plen || !word623(u+6) ||
       ncm65_csum(ip+8,ip+24,17,u,plen) ||
#ifdef RECS624
       !records624(u+8,plen-8,&bits,&r)) {
#else
       !records623(u+8,plen-8,&bits)) {
#endif
        c->obs[2]++; return;
    }
#ifdef RECS624
    c->rr[0]+=r.a; c->rr[1]+=r.aaaa; c->rr[2]+=r.ptr; c->rr[3]+=r.srv;
    c->rr[4]+=r.txt; c->rr[5]+=r.other; c->rr[6]+=r.zero; c->rr[7]+=r.zeroService;
    c->rr[8]+=r.addressOnly; c->rr[9]+=r.empty;
#ifdef NEXT626
    for(U i=0;i<24;i++) c->rn[i]+=r.rn[i];
    for(U i=0;i<RN626_SLOTS;i++) {
        if(!(r.rnPtr[i]|r.rnPtrZ[i]|r.rnSrv[i]|r.rnSrvZ[i])) continue;
        U j=0;
        for(;j<RN626_SLOTS;j++)
            if((c->rnPtr[j]|c->rnPtrZ[j]|c->rnSrv[j]|c->rnSrvZ[j]) &&
               c->rnLen[j]==r.rnLen[i] && c->rnHash[j]==r.rnHash[i]) break;
        if(j==RN626_SLOTS)
            for(j=0;j<RN626_SLOTS;j++)
                if(!(c->rnPtr[j]|c->rnPtrZ[j]|c->rnSrv[j]|c->rnSrvZ[j])) break;
        if(j==RN626_SLOTS) c->rnMiss+=r.rnPtr[i]+r.rnPtrZ[i]+r.rnSrv[i]+r.rnSrvZ[i];
        else {
            c->rnLen[j]=r.rnLen[i]; c->rnHash[j]=r.rnHash[i];
            c->rnPtr[j]+=r.rnPtr[i]; c->rnPtrZ[j]+=r.rnPtrZ[i];
            c->rnSrv[j]+=r.rnSrv[i]; c->rnSrvZ[j]+=r.rnSrvZ[i];
        }
    }
    c->rnMiss+=r.rnMiss;
#endif
#endif
    c->obs[3]++;
    for(U i=0;i<4;i++) if(bits&(1u<<i)) c->obs[4+i]++;
}

#endif /* MDNS_PARSER_ONLY */
