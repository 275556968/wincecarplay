// Strict PKCS#1 RSAPublicKey DER parser and reverse canonical DER X.509 builder.
// Freestanding, zero writable globals (.data).
static const B *element40_45(const B **at,const B *end,B tag) {
    const B *p=*at;
    if(end-p<2 || *p++!=tag) return 0;
    U len=*p++;
    if(len>=128) {
        U n=len-128;
        if(!n || n>2 || (U)(end-p)<n || !*p) return 0;
        len=*p++;
        if(n==2) len=(len<<8)|*p++;
        if(len<128) return 0;
    }
    if(!len || len>(U)(end-p)) return 0;
    *at=p;
    return p+len;
}

static U parse_pkcs1_pub45(const B *der,U len,br_rsa_public_key *pk) {
    const B *p=der,*end=der+len;
    if(!der || !pk || element40_45(&p,end,0x30)!=end) return 0;
    const B *modEnd=element40_45(&p,end,2);
    if(!modEnd || modEnd-p!=257 || *p++ || !(*p&128) || !(modEnd[-1]&1)) return 0;
    const B *n=p;
    p=modEnd;
    if(element40_45(&p,end,2)!=end || end-p>4 || (*p&128) ||
       (!*p && (end-p<2 || !(p[1]&128)))) return 0;
    U exp=0;
    for(const B *q=p;q<end;q++) exp=(exp<<8)|*q;
    if(exp<3 || !(exp&1)) return 0;
    pk->n=(B*)n; pk->nlen=256;
    pk->e=(B*)p; pk->elen=(U)(end-p);
    return 1;
}

static U der_bytes45(B *buf,U *pos,const B *src,U n) {
    if(n>*pos) return 0;
    *pos-=n;
    for(U i=0;i<n;i++) buf[*pos+i]=src[i];
    return 1;
}

static U der_tag45(B *buf,U *pos,B tag,U end) {
    if(end<*pos) return 0;
    U len=end-*pos;
    if(len>65535u) return 0;
    U need=len<128?2:len<256?3:4;
    if(*pos<need) return 0;
    if(len<128) buf[--(*pos)]=(B)len;
    else if(len<256) { buf[--(*pos)]=(B)len; buf[--(*pos)]=0x81; }
    else { buf[--(*pos)]=(B)len; buf[--(*pos)]=(B)(len>>8); buf[--(*pos)]=0x82; }
    buf[--(*pos)]=tag;
    return 1;
}

static U der_uint45(B *buf,U *pos,const B *val,U n) {
    U end=*pos,off=0;
    while(off<n && !val[off]) off++;
    if(off==n) {
        static const B z=0;
        if(!der_bytes45(buf,pos,&z,1)) return 0;
    } else {
        U take=n-off;
        if(!der_bytes45(buf,pos,val+off,take)) return 0;
        if(val[off]&128) {
            static const B z=0;
            if(!der_bytes45(buf,pos,&z,1)) return 0;
        }
    }
    return der_tag45(buf,pos,2,end);
}

static U der_u32_45(B *buf,U *pos,U v) {
    B raw[4];
    for(U i=4;i;i--) { raw[i-1]=(B)v; v>>=8; }
    return der_uint45(buf,pos,raw,4);
}

static U der_bitstr45(B *buf,U *pos,U end) {
    static const B z=0;
    if(!der_bytes45(buf,pos,&z,1)) return 0;
    return der_tag45(buf,pos,3,end);
}

static U der_name_cn45(B *buf,U *pos,const char *cn) {
    static const B oidCn[]={6,3,0x55,4,3};
    U seqEnd=*pos,cnLen=strlen(cn);
    U strEnd=*pos;
    if(!der_bytes45(buf,pos,(const B*)cn,cnLen) || !der_tag45(buf,pos,12,strEnd)) return 0;
    if(!der_bytes45(buf,pos,oidCn,sizeof(oidCn)) || !der_tag45(buf,pos,0x30,seqEnd)) return 0;
    if(!der_tag45(buf,pos,0x31,seqEnd)) return 0;
    return der_tag45(buf,pos,0x30,seqEnd);
}

static U build_name_cn45(B *out,U cap,const char *cn) {
    B tmp[128];
    U pos=sizeof(tmp);
    if(!der_name_cn45(tmp,&pos,cn)) return 0;
    U n=sizeof(tmp)-pos;
    if(n>cap) return 0;
    memcpy(out,tmp+pos,n);
    return n;
}

static U sign_x509_45(B *out,U cap,U serial,const char *issuerCn,const char *subjectCn,
                      const char *sanDns,U isCa,const br_rsa_public_key *subjectPk,
                      const br_rsa_private_key *signerSk) {
    static const B algRsa[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,1,5,0};
    static const B algSha256Rsa[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,11,5,0};
    static const B ver2[]={0xa0,3,2,1,2};
    static const B validity[]={
        0x30,30,
        0x17,13,'2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x17,13,'4','0','0','1','0','1','0','0','0','0','0','0','Z'
    };
    static const B bcCa[]={0x30,15,6,3,0x55,0x1d,19,1,1,0xff,4,5,0x30,3,1,1,0xff};
    static const B bcLeaf[]={0x30,12,6,3,0x55,0x1d,19,1,1,0xff,4,2,0x30,0};
    static const B kuCa[]={0x30,14,6,3,0x55,0x1d,15,1,1,0xff,4,4,3,2,1,6};
    static const B kuLeaf[]={0x30,14,6,3,0x55,0x1d,15,1,1,0xff,4,4,3,2,5,0xa0};
    static const B oidSan[]={6,3,0x55,0x1d,17};
    B tbs[1280],digest[32],sig[256];
    if(!out || !issuerCn || !subjectCn || !subjectPk || !signerSk || signerSk->n_bitlen!=2048) return 0;
    U pos=sizeof(tbs);

    // Extensions [3] EXPLICIT SEQUENCE
    U extWrapEnd=pos,extSeqEnd=pos;
    if(sanDns && sanDns[0]) {
        U sanExtEnd=pos,octEnd=pos,sanSeqEnd=pos,dnsLen=strlen(sanDns),dnsEnd=pos;
        if(!der_bytes45(tbs,&pos,(const B*)sanDns,dnsLen) || !der_tag45(tbs,&pos,0x82,dnsEnd)) goto fail;
        if(!der_tag45(tbs,&pos,0x30,sanSeqEnd) || !der_tag45(tbs,&pos,4,octEnd)) goto fail;
        if(!der_bytes45(tbs,&pos,oidSan,sizeof(oidSan)) || !der_tag45(tbs,&pos,0x30,sanExtEnd)) goto fail;
    }
    const B *ku=isCa?kuCa:kuLeaf,*bc=isCa?bcCa:bcLeaf;
    U kuLen=isCa?sizeof(kuCa):sizeof(kuLeaf),bcLen=isCa?sizeof(bcCa):sizeof(bcLeaf);
    if(!der_bytes45(tbs,&pos,ku,kuLen) || !der_bytes45(tbs,&pos,bc,bcLen)) goto fail;
    if(!der_tag45(tbs,&pos,0x30,extSeqEnd) || !der_tag45(tbs,&pos,0xa3,extWrapEnd)) goto fail;

    // SubjectPublicKeyInfo
    U spkiEnd=pos,bitEnd=pos,rsaEnd=pos;
    if(!der_uint45(tbs,&pos,subjectPk->e,subjectPk->elen) ||
       !der_uint45(tbs,&pos,subjectPk->n,subjectPk->nlen) ||
       !der_tag45(tbs,&pos,0x30,rsaEnd) ||
       !der_bitstr45(tbs,&pos,bitEnd) ||
       !der_bytes45(tbs,&pos,algRsa,sizeof(algRsa)) ||
       !der_tag45(tbs,&pos,0x30,spkiEnd)) goto fail;

    // subject, validity, issuer, signature alg, serial, version, outer TBS SEQUENCE
    if(!der_name_cn45(tbs,&pos,subjectCn) ||
       !der_bytes45(tbs,&pos,validity,sizeof(validity)) ||
       !der_name_cn45(tbs,&pos,issuerCn) ||
       !der_bytes45(tbs,&pos,algSha256Rsa,sizeof(algSha256Rsa)) ||
       !der_u32_45(tbs,&pos,serial) ||
       !der_bytes45(tbs,&pos,ver2,sizeof(ver2)) ||
       !der_tag45(tbs,&pos,0x30,sizeof(tbs))) goto fail;

    U tbsLen=sizeof(tbs)-pos;
    br_sha256_context hc;
    br_sha256_init(&hc);
    br_sha256_update(&hc,tbs+pos,tbsLen);
    br_sha256_out(&hc,digest);
    if(!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256,digest,sizeof(digest),signerSk,sig)) goto fail;

    // Assemble Certificate right-to-left inside out[0..cap)
    U outPos=cap;
    U sigBitEnd=outPos;
    if(!der_bytes45(out,&outPos,sig,sizeof(sig)) ||
       !der_bitstr45(out,&outPos,sigBitEnd) ||
       !der_bytes45(out,&outPos,algSha256Rsa,sizeof(algSha256Rsa)) ||
       !der_bytes45(out,&outPos,tbs+pos,tbsLen) ||
       !der_tag45(out,&outPos,0x30,cap)) goto fail;

    U certLen=cap-outPos;
    memmove(out,out+outPos,certLen);
    wipe(digest,sizeof(digest));
    wipe(sig,sizeof(sig));
    wipe(tbs,sizeof(tbs));
    return certLen;
fail:
    wipe(digest,sizeof(digest));
    wipe(sig,sizeof(sig));
    wipe(tbs,sizeof(tbs));
    return 0;
}
