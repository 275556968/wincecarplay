// Compare CDC Ethernet descriptors on the same configuration snapshot.
// 6.19 uses ctrl 2. 6.20 selects only after both reads succeed.
#pragma once
enum { MAC_UNKNOWN, MAC_ABSENT, MAC_IO, MAC_INVALID, MAC_OK };
enum { MAC_UNCOMPARED, MAC_SAME, MAC_DIFFERENT };

static U mac619_string(const Host19 *f,U h,Snapshot *snap,U *cleanup,
                       B *buf,B idx,B *out) {
    if(!idx) return MAC_ABSENT;
    if(*cleanup || stop19(snap)) return MAC_UNKNOWN;
    U n=0;
    if(ncm65_desc(f,h,snap,cleanup,3,idx,0x0409,buf,256,&n)) return MAC_IO;
    if(n<4 || n>256 || buf[1]!=3 || buf[0]<4 || buf[0]>n || (buf[0]&1))
        return MAC_INVALID;
    return ncm65_decode_mac(buf,n,out)?MAC_OK:MAC_INVALID;
}

static void mac619_compare(const Host19 *f,U h,Snapshot *snap,U *cleanup,
                           B *cfg,Pair46Stat *p) {
    p->mac2State=p->mac4State=MAC_UNKNOWN;
    p->macRelation=MAC_UNCOMPARED;
    p->ncmMacRead=0;
    for(U i=0;i<8;i++) {
        U n=0;
        if(*cleanup || stop19(snap) ||
           ncm65_desc(f,h,snap,cleanup,2,(B)i,0,cfg,9,&n) ||
           n!=9 || cfg[0]!=9 || cfg[1]!=2) return;
        if(cfg[5]!=5) continue;
        U len=cfg[2]|((U)cfg[3]<<8);
        if(len<9 || len>512 || *cleanup || stop19(snap) ||
           ncm65_desc(f,h,snap,cleanup,2,(B)i,0,cfg,len,&n) ||
           n!=len || cfg[0]!=9 || cfg[1]!=2 || cfg[5]!=5 ||
           (cfg[2]|((U)cfg[3]<<8))!=len) return;
        U cur=0,seen=0;
        B idx[2]={0,0};
        for(U pos=0;pos<len;) {
            if(len-pos<2) return;
            B *d=cfg+pos;
            if(d[0]<2 || d[0]>len-pos) return;
            if(d[1]==4) {
                if(d[0]<9) return;
                cur=d[2];
            } else if(d[1]==0x24 && (cur==2 || cur==4)) {
                if(d[0]<3) return;
                if(d[2]==0x0f) {
                    if(d[0]<13) return;
                    U slot=cur==4;
                    if((seen&(1u<<slot)) && idx[slot]!=d[3]) return;
                    seen|=1u<<slot;
                    idx[slot]=d[3];
                }
            }
            pos+=d[0];
        }
        B other[6];
        p->mac2State=mac619_string(f,h,snap,cleanup,cfg,idx[0],ncmHostMac);
        p->ncmMacRead=p->mac2State==MAC_OK;
        p->mac4State=mac619_string(f,h,snap,cleanup,cfg,idx[1],other);
        if(p->ncmMacRead && p->mac4State==MAC_OK)
            p->macRelation=memcmp(ncmHostMac,other,6)?MAC_DIFFERENT:MAC_SAME;
#ifdef NEXT620
        if(p->macRelation==MAC_DIFFERENT) {
            if(p->ncmMode==2) memcpy(ncmHostMac,other,sizeof(other));
            p->ncmMacCtrlIf=p->ncmMode==2?4:2;
        } else p->ncmMacRead=0;
#endif
        wipe46(other,sizeof(other));
        if(!*cleanup) wipe46(cfg,len>256?len:256);
        return;
    }
}
