// Structural checks only. No device names, randoms, session IDs or wire bytes
// leave the SSPI-owned output buffer. Accept exactly one complete first flight.
typedef struct { U wire,legacy,versions,suites,gcm12,suite13; } Offer;
static U u16(const B *p) { return ((U)p[0]<<8)|p[1]; }
static U versionBit(U v) { return v>=769 && v<=772 ? 1u<<(v-769) : 0; }
static void cipher(Offer *o,U id) {
    if(id==0xc02f || id==0xc030) o->gcm12=1; // ECDHE_RSA with AES-GCM
    if(id>=0x1301 && id<=0x1303) o->suite13=1;
}
static U hello42(const B *p,U n,Offer *o) {
    if(n<11 || n>32768) return 0;
    const B *end=p+n;
    // Some older stacks put a TLS version inside the SSLv2-compatible format.
    // Recognize it separately. Never treat it as a modern TLS offer.
    if(p[0]&0x80) {
        U lists=u16(p+5),sid=u16(p+7),challenge=u16(p+9);
        if((u16(p)&0x7fff)!=n-2 || p[2]!=1 || p[3]!=3 || p[4]>3 ||
           !lists || sid>32 || challenge<16 || challenge>32 ||
           lists+sid+challenge!=n-11) return 0;
        while(lists>=3) { lists-=3; o->suites++; }
        if(lists) return 0;
        o->legacy=u16(p+3); o->wire=2;
        return 1;
    }
    if(n<50 || n>16389 || p[0]!=22 || p[1]!=3 || p[2]>3 ||
       u16(p+3)!=n-5 || p[5]!=1 || p[6] || u16(p+7)!=n-9) return 0;
    p+=9;
    if(p[0]!=3 || p[1]>3 || p[34]>32) return 0;
    o->legacy=u16(p);
    U skip=35+p[34];
    if((U)(end-p)<skip+2) return 0;
    p+=skip;
    U count=u16(p); p+=2;
    if(!count || (count&1) || (U)(end-p)<count+2) return 0;
    o->suites=count>>1;
    for(U j=0;j<count;j+=2) cipher(o,u16(p+j));
    p+=count;
    U comp=*p++,nullComp=0;
    if(!comp || (U)(end-p)<comp) return 0;
    while(comp--) if(!*p++) nullComp=1;
    if(!nullComp) return 0;
    if(p!=end) {
        if(end-p<2 || u16(p)!=(U)(end-p)-2) return 0;
        p+=2;
        U seen=0;
        while(p<end) {
            if(end-p<4) return 0;
            U kind=u16(p),len=u16(p+2); p+=4;
            if((U)(end-p)<len) return 0;
            if(kind==43) { // supported_versions
                if(seen || len<3 || !(len&1) || p[0]!=len-1) return 0;
                seen=1;
                for(U j=1;j<len;j+=2) o->versions|=versionBit(u16(p+j));
                if(!o->versions || ((o->versions&8) && o->legacy!=771)) return 0;
            }
            p+=len;
        }
    }
    o->wire=1;
    return 1;
}
static U modern42(const Offer *o) {
    if(o->wire!=1) return 0;
    U offered=o->versions?o->versions:versionBit(o->legacy);
    return (offered&4)!=0 || ((offered&8) && o->suite13);
}
