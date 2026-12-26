// No copied names or record data. Only the final three labels are compared
// to a fixed set of service types. Bound both expansion and packet work.
static int label26(const B *d,U n,const char *literal) {
    for(U i=0;i<n;i++) {
        U c=d[i];
        if(c>='A' && c<='Z') c+=32;
        if(!literal[i] || c!=(U)literal[i]) return 0;
    }
    return !literal[n];
}
static U tag26(const B *d,U n) {
    if(label26(d,n,"_carplay-ctrl")) return 1;
    if(label26(d,n,"_carplay")) return 2;
    if(label26(d,n,"_airplay")) return 4;
    if(label26(d,n,"_raop")) return 8;
#ifdef RECORD27
    if(label26(d,n,"_remoted")) return 16;
    if(label26(d,n,"_remotepairing")) return 32;
    if(label26(d,n,"_apple-mobdev2")) return 64;
    if(label26(d,n,"_apple-pairable")) return 128;
    if(label26(d,n,"_tcp")) return 1024;
    if(label26(d,n,"_udp")) return 2048;
    if(label26(d,n,"local")) return 4096;
    // _services._dns-sd._udp.local is a meta-query, not a UDP application.
    if(label26(d,n,"_dns-sd")) return 0;
    if(n>1 && d[0]=='_') return 256;
#else
    if(label26(d,n,"_tcp")) return 16;
    if(label26(d,n,"local")) return 32;
#endif
    return 0;
}
static int name26(const B *p,U n,U *at,U *mask,U *budget) {
    U pos=*at,end=0,expanded=1,a=0,b=0,c=0;
    for(U steps=0;steps<128 && pos<n && *budget;steps++) {
        (*budget)--;
        U size=p[pos++];
        if(!size) {
            *at=end?end:pos;
#ifdef RECORD27
            *mask=(a && a<=256 && c==4096)?(b==1024?a:b==2048?512:0):0;
#else
            *mask=(a<16 && b==16 && c==32)?a:0;
#endif
            return 1;
        }
        if((size&192)==192) {
            if(pos>=n) return 0;
            U target=((size&63)<<8)|p[pos];
            if(target<12 || target>=pos-1) return 0;
            if(!end) end=pos+1;
            pos=target;
            continue;
        }
        if(size>63 || pos+size>n || expanded+size+1>255) return 0;
        a=b; b=c; c=tag26(p+pos,size);
        expanded+=size+1; pos+=size;
    }
    return 0;
}
static int dns26(const B *p,U n,Dns26 *d) {
    if(n<12 || (p[2]&0x7a) || (p[3]&15)) return 0;
    U reply=p[2]&128,questions=be24(p+4);
    U total=questions+be24(p+6)+be24(p+8)+be24(p+10);
    if(!total || total>128) return 0;
#ifdef RECORD27
    U qt=0,rt=0;
#endif
    U at=12,q=0,rr=0,bye=0,srv=0,budget=1024;
    for(U j=0;j<total;j++) {
        U owner;
        if(!name26(p,n,&at,&owner,&budget) || at+4>n) return 0;
        U type=be24(p+at),cls=be24(p+at+2)&32767;
        at+=4;
#ifdef RECORD27
        if(cls==1) {
            U bit=type==1?1:type==28?2:type==12?4:type==33?8:type==16?16:
                  type==255?32:type==47?64:128;
            if(j>=questions) rt|=bit;
            else if(!reply) qt|=bit;
        }
#endif
        if(j<questions) { if(cls==1 && !reply) q|=owner; continue; }
        if(at+6>n) return 0;
        U live=be24(p+at)|be24(p+at+2),len=be24(p+at+4);
        at+=6;
        if(at+len>n) return 0;
        if(cls==1 && (type==12 || type==33 || type==16)) {
            U target=0;
            if(type==12 || type==33) {
                U cursor=at+(type==33?6:0);
                if(cursor>=at+len || !name26(p,n,&cursor,&target,&budget) || cursor!=at+len) return 0;
            }
            if(type==16) {
                for(U k=0;k<len;) { k+=1u+p[at+k]; if(k>len) return 0; }
            }
            U mask=owner|(type==12?target:0);
            if(!live) bye|=mask;
            else {
                rr|=mask;
                if(reply && type==33 && be24(p+at+4)) srv|=owner;
            }
        }
        at+=len;
    }
    if(at!=n) return 0;
    // Commit only complete packets. Query-side known answers/probes are
    // never counted as a received advertisement.
#ifdef RECORD27
    if(reply) d->replyTypes|=rt;
    else { d->qTypes|=qt; d->probeTypes|=rt; }
#endif
    if(reply) { d->replies++; d->responseRR|=rr; d->srv|=srv; d->goodbye|=bye; }
    else { d->queries++; d->questions|=q; d->queryRR|=rr; }
    return 1;
}
