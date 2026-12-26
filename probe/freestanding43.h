// Tiny freestanding runtime for this ARM target, no host CRT.
#ifndef FREESTANDING43_EXT_MEM
#ifdef NEXT688
void *memcpy(void *d,const void *s,size_t n) {
    B *dst=(B*)d;
    const B *src=(const B*)s;
    if((((uintptr_t)dst|(uintptr_t)src)&3u)==0u && n>=4u) {
        U *dw=(U*)dst;
        const U *sw=(const U*)src;
        while(n>=32u) {
            U w0=sw[0],w1=sw[1],w2=sw[2],w3=sw[3];
            U w4=sw[4],w5=sw[5],w6=sw[6],w7=sw[7];
            dw[0]=w0;dw[1]=w1;dw[2]=w2;dw[3]=w3;
            dw[4]=w4;dw[5]=w5;dw[6]=w6;dw[7]=w7;
            dw+=8;sw+=8;n-=32u;
        }
        while(n>=4u) { *dw++=*sw++; n-=4u; }
        dst=(B*)dw;src=(const B*)sw;
    }
    while(n--) *dst++=*src++;
    return d;
}
void *memmove(void *d,const void *s,size_t n) {
    if((uintptr_t)d<=(uintptr_t)s) return memcpy(d,s,n);
    while(n) { n--; ((B*)d)[n]=((const B*)s)[n]; }
    return d;
}
void *memset(void *d,int v,size_t n) {
    B *dst=(B*)d;
    B b=(B)v;
    if(((uintptr_t)dst&3u)==0u && n>=16u) {
        U wv=(U)b*0x01010101u;
        U *dw=(U*)dst;
        while(n>=16u) { dw[0]=wv;dw[1]=wv;dw[2]=wv;dw[3]=wv; dw+=4;n-=16u; }
        while(n>=4u) { *dw++=wv; n-=4u; }
        dst=(B*)dw;
    }
    while(n--) *dst++=b;
    return d;
}
int memcmp(const void *d,const void *s,size_t n) {
    for(U i=0;i<n;i++) {
        int delta=((const B*)d)[i]-((const B*)s)[i];
        if(delta) return delta;
    }
    return 0;
}
void __aeabi_memclr(void *d,U n) { memset(d,0,n); }
void __aeabi_memclr4(void *d,U n) { memset(d,0,n); }
void __aeabi_memcpy(void *d,const void *s,U n) { memcpy(d,s,n); }
void __aeabi_memcpy4(void *d,const void *s,U n) { memcpy(d,s,n); }
#else
void *memcpy(void *d,const void *s,size_t n) {
    for(U i=0;i<n;i++) ((B*)d)[i]=((const B*)s)[i];
    return d;
}
void *memmove(void *d,const void *s,size_t n) {
    if((uintptr_t)d<=(uintptr_t)s) return memcpy(d,s,n);
    while(n) { n--; ((B*)d)[n]=((const B*)s)[n]; }
    return d;
}
void *memset(void *d,int v,size_t n) {
    for(U i=0;i<n;i++) ((B*)d)[i]=(B)v;
    return d;
}
int memcmp(const void *d,const void *s,size_t n) {
    for(U i=0;i<n;i++) {
        int delta=((const B*)d)[i]-((const B*)s)[i];
        if(delta) return delta;
    }
    return 0;
}
void __aeabi_memclr(void *d,U n) { memset(d,0,n); }
void __aeabi_memclr4(void *d,U n) { memset(d,0,n); }
void __aeabi_memcpy(void *d,const void *s,U n) { memcpy(d,s,n); }
void __aeabi_memcpy4(void *d,const void *s,U n) { memcpy(d,s,n); }
#endif
#endif
size_t strlen(const char *s) { U i=0; while(s[i]) i++; return i; }

// AAPCS 32-bit signed division helper. The quotient is returned in r0,
// the remainder in r1. Zig targets little-endian ARM here.
uint64_t __aeabi_idivmod(int x,int y) {
    U a=x<0?0u-(U)x:(U)x, b=y<0?0u-(U)y:(U)y, q=0,r=0;
    for(U i=32;i;i--) {
        r=(r<<1)|((a>>(i-1))&1);
        U take=r>=b;
        r-=b & (0u-take);
        q=(q<<1)|take;
    }
    if((x<0)!=(y<0)) q=0u-q;
    if(x<0) r=0u-r;
    return q|((uint64_t)r<<32);
}
int __aeabi_idiv(int x,int y) { return (int)__aeabi_idivmod(x,y); }
