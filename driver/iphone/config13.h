// Only read the DWORD size and standard 9-byte descriptor prefix. The
// CE6 configuration on this head unit reports 32, vs 28 in the CE5 model.
// No indexing arrays by sizeof(Config), and no use of trailing pointer fields.
_Static_assert(offsetof(Config,desc)==4 && offsetof(Interface,desc)==4,"descriptor prefix");

static U sample13(const Device *dev,Find lookup,Function13 *out,B num,B alt) {
    const Interface *item=lookup(dev,num,alt);
    if(!item) { out->result=2; return 0; }
    U size=item->bytes;
    out->bytes=size;
    if(size!=24 && size!=28 && size!=32) { out->result=3; return 0; }
    const B *d=item->desc;
    out->length=d[0]; out->type=d[1];
    if(d[0]!=9 || d[1]!=4 || d[2]!=num || d[3]!=alt || d[4]>15) {
        out->result=4;
        return 0;
    }
    out->number=d[2]; out->alternate=d[3]; out->endpoints=d[4];
    out->cls=d[5]; out->sub=d[6]; out->protocol=d[7]; out->result=1;
    if(d[5]!=0xff || d[6]!=0xfd || d[7]!=1) return 0;
    return d[4]==2 ? 2 : 1;
}

static U configuration13(const Device *dev,const UsbFns *f,const Config *cfg,Snapshot *s) {
    if(cfg->bytes!=28 && cfg->bytes!=32) return BAD_CONFIG12;
    const B *d=cfg->desc;
    s->headerLen=d[0]; s->headerType=d[1];
    if(d[0]!=9 || d[1]!=2) return BAD_CONFIG12;
    U total=d[2]|(d[3]<<8),n=d[4],value=d[5];
    if(!value || !n || n>16 || total<9+9*n || !(d[7]&0x80)) return BAD_CONFIG12;
    s->config=value; s->total=total; s->interfaces=n;
    // Only request combinations actually present in this phone's four samples.
    // A new shape is still a valid header, but we won't guess its interface IDs.
    static const B lengths[]={39,149,62,117},counts[]={1,3,2,3};
#ifdef ROUTE15
    // New iPhone modes may present different configuration numbers. Query
    // only alt 0 by OS accessor. Never infer NCM from a value or from ipheth.
    s->profile=value<=4 && lengths[value-1]==total && counts[value-1]==n;
    if(!f->lookup || n>8) return VALID12;
    s->lookup=1;
    s->step=4;
    for(U j=0;j<n;j++) (void)sample13(dev,f->lookup,&s->functions[j],j,0);
    return VALID12;
#else
    if(value>4 || lengths[value-1]!=total || counts[value-1]!=n) return VALID12;
    s->profile=1;
    if(!f->lookup) return VALID12;
    s->lookup=1;
    s->step=4;
    U found=0;
    for(U j=0;j<n;j++) {
        U net=sample13(dev,f->lookup,&s->functions[j],j,0);
        if(j==2) found=net;
    }
    if(value!=4) return VALID12;
    s->net=found?1:2;
    if(!found) return VALID12;
    U mask=0;
    for(U alt=1;alt<=2;alt++) {
        if(sample13(dev,f->lookup,&s->functions[2+alt],2,alt)==2) mask|=1u<<alt;
    }
    s->altMask=mask;
    return VALID12;
#endif
}

