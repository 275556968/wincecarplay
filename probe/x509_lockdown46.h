// Lockdown-compatible X.509 v3 DER signer, PEM/Base64 codec, and 2048-bit RSA pubkey parser.
// Empty DN (0x30 0x00) matches standard USB Lockdown pairing. Freestanding, zero .data.
#pragma once

static void wipe46(void *data,U n) {
    volatile B *p=(volatile B*)data;
    for(U i=0;i<n;i++) p[i]=0;
}

static U all_zero46(const volatile void *data,U n) {
    const volatile B *p=(const volatile B*)data;
    for(U i=0;i<n;i++) if(p[i]) return 0;
    return 1;
}

#ifndef USB_CHILD
static U decode_b64_46(const B *src,const B *end,B *out,U cap) {
    U acc=0,bits=0,count=0,pad=0,any=0;
    for(const B *p=src;p<end;p++) {
        U c=*p,v;
        if(c==32 || c==9 || c==10 || c==13) continue;
        any=1;
        if(c=='=') { if(++pad>2) return 0; continue; }
        if(pad) return 0;
        if(c>='A' && c<='Z') v=c-'A';
        else if(c>='a' && c<='z') v=c-'a'+26;
        else if(c>='0' && c<='9') v=c-'0'+52;
        else if(c=='+') v=62;
        else if(c=='/') v=63;
        else return 0;
        acc=(acc<<6)|v;
        bits+=6;
        if(bits>=8) {
            bits-=8;
            if(count>=cap) return 0;
            out[count++]=(B)(acc>>bits);
            acc&=(1u<<bits)-1;
        }
    }
    return any && !acc && bits==2*pad && count?count:0;
}

static U b64_encode46(const B *in,U inLen,B *out,U cap,U wrap64) {
    static const char tbl[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    U pos=0,col=0;
    for(U i=0;i<inLen;i+=3) {
        U rem=inLen-i;
        U v=(U)in[i]<<16;
        if(rem>1) v|=(U)in[i+1]<<8;
        if(rem>2) v|=(U)in[i+2];
        B ch[4]={
            (B)tbl[(v>>18)&63],
            (B)tbl[(v>>12)&63],
            rem>1?(B)tbl[(v>>6)&63]:(B)'=',
            rem>2?(B)tbl[v&63]:(B)'='
        };
        for(U j=0;j<4;j++) {
            if(wrap64 && col==64) {
                if(pos>=cap) return 0;
                out[pos++]='\n';
                col=0;
            }
            if(pos>=cap) return 0;
            out[pos++]=ch[j];
            col++;
        }
    }
    return pos;
}

static U pem_cert46(const B *der,U derLen,B *out,U cap) {
    static const char head[]="-----BEGIN CERTIFICATE-----\n";
    static const char tail[]="\n-----END CERTIFICATE-----\n";
    U hLen=sizeof(head)-1,tLen=sizeof(tail)-1;
    if(!der || !derLen || !out || cap<=hLen+tLen) return 0;
    memcpy(out,head,hLen);
    U body=b64_encode46(der,derLen,out+hLen,cap-hLen-tLen,1);
    if(!body) return 0;
    memcpy(out+hLen+body,tail,tLen);
    return hLen+body+tLen;
}

static const B *der_elt46(const B **at,const B *end,B tag) {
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

static U parse_pubkey46(const B *der,U len,U format,br_rsa_public_key *pk) {
    static const B rsaAlg[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,1,5,0};
    const B *p=der,*end=der+len;
    if(!der || !pk || der_elt46(&p,end,0x30)!=end) return 0;
    if(format==2) {
        if((U)(end-p)<sizeof(rsaAlg)) return 0;
        for(U j=0;j<sizeof(rsaAlg);j++) if(*p++!=rsaAlg[j]) return 0;
        if(der_elt46(&p,end,3)!=end || *p++ || der_elt46(&p,end,0x30)!=end) return 0;
    } else if(format!=1) return 0;
    const B *modEnd=der_elt46(&p,end,2);
    if(!modEnd || modEnd-p!=257 || *p++ || !(*p&128) || !(modEnd[-1]&1)) return 0;
    const B *n=p;
    p=modEnd;
    if(der_elt46(&p,end,2)!=end || end-p>4 || (*p&128) ||
       (!*p && (end-p<2 || !(p[1]&128)))) return 0;
    U exp=0;
    for(const B *q=p;q<end;q++) exp=(exp<<8)|*q;
    if(exp<3 || !(exp&1)) return 0;
    pk->n=(B*)n; pk->nlen=256;
    pk->e=(B*)p; pk->elen=(U)(end-p);
    return 1;
}
#endif

static U rev_bytes46(B *buf,U *pos,const B *src,U n) {
    if(n>*pos) return 0;
    *pos-=n;
    for(U i=0;i<n;i++) buf[*pos+i]=src[i];
    return 1;
}

static U rev_tag46(B *buf,U *pos,B tag,U end) {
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

static U rev_uint46(B *buf,U *pos,const B *val,U n) {
    U end=*pos,off=0;
    while(off<n && !val[off]) off++;
    if(off==n) {
        static const B z=0;
        if(!rev_bytes46(buf,pos,&z,1)) return 0;
    } else {
        U take=n-off;
        if(!rev_bytes46(buf,pos,val+off,take)) return 0;
        if(val[off]&128) {
            static const B z=0;
            if(!rev_bytes46(buf,pos,&z,1)) return 0;
        }
    }
    return rev_tag46(buf,pos,2,end);
}

static U rev_u32_46(B *buf,U *pos,U v) {
    B raw[4];
    for(U i=4;i;i--) { raw[i-1]=(B)v; v>>=8; }
    return rev_uint46(buf,pos,raw,4);
}

static U rev_bitstr46(B *buf,U *pos,U end) {
    static const B z=0;
    if(!rev_bytes46(buf,pos,&z,1)) return 0;
    return rev_tag46(buf,pos,3,end);
}

// role: 0 = Root CA (BC=CA, no KeyUsage), 1 = Host (BC=leaf + KU), 2 = Device (BC=leaf + SKI + KU).
static U sign_lockdown_x509_46(B *out,U cap,B *tbs,U tbsCap,U serial,U role,
                               const br_rsa_public_key *subjectPk,
                               const br_rsa_private_key *signerSk) {
    static const B emptyDn[]={0x30,0x00};
    static const B algRsa[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,1,5,0};
    static const B algSha256Rsa[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,11,5,0};
    static const B ver2[]={0xa0,3,2,1,2};
    static const B validity[]={
        0x30,30,
        0x17,13,'2','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x17,13,'3','4','1','2','3','1','2','3','5','9','5','9','Z'
    };
    static const B bcCa[]={0x30,15,6,3,0x55,0x1d,19,1,1,0xff,4,5,0x30,3,1,1,0xff};
    static const B bcLeaf[]={0x30,12,6,3,0x55,0x1d,19,1,1,0xff,4,2,0x30,0};
    static const B kuLeaf[]={0x30,14,6,3,0x55,0x1d,15,1,1,0xff,4,4,3,2,5,0xa0};
    static const B skiHead[]={0x30,29,6,3,0x55,0x1d,14,4,22,4,20};
    B digest[32],sig[256],ski[20];
    if(!out || !tbs || tbsCap<1280 || !serial || role>2 ||
       !subjectPk || subjectPk->nlen!=256 || !subjectPk->elen ||
       !signerSk || signerSk->n_bitlen!=2048) return 0;

    // Precompute PKCS#1 SubjectKeyIdentifier SHA-1 for Device cert without overflowing tbs.
    if(role==2) {
        B pkcs1[280];
        U p1=sizeof(pkcs1);
        if(!rev_uint46(pkcs1,&p1,subjectPk->e,subjectPk->elen) ||
           !rev_uint46(pkcs1,&p1,subjectPk->n,subjectPk->nlen) ||
           !rev_tag46(pkcs1,&p1,0x30,sizeof(pkcs1))) {
            wipe46(pkcs1,sizeof(pkcs1));
            return 0;
        }
        br_sha1_context s1;
        br_sha1_init(&s1);
        br_sha1_update(&s1,pkcs1+p1,sizeof(pkcs1)-p1);
        br_sha1_out(&s1,ski);
        wipe46(&s1,sizeof(s1));
        wipe46(pkcs1,sizeof(pkcs1));
    } else wipe46(ski,sizeof(ski));

    U pos=tbsCap;
    // Extensions [3] EXPLICIT SEQUENCE
    U extWrapEnd=pos,extSeqEnd=pos;
    if(role==0) {
        if(!rev_bytes46(tbs,&pos,bcCa,sizeof(bcCa))) goto fail;
    } else {
        if(!rev_bytes46(tbs,&pos,kuLeaf,sizeof(kuLeaf))) goto fail;
        if(role==2) {
            if(!rev_bytes46(tbs,&pos,ski,sizeof(ski)) ||
               !rev_bytes46(tbs,&pos,skiHead,sizeof(skiHead))) goto fail;
        }
        if(!rev_bytes46(tbs,&pos,bcLeaf,sizeof(bcLeaf))) goto fail;
    }
    if(!rev_tag46(tbs,&pos,0x30,extSeqEnd) || !rev_tag46(tbs,&pos,0xa3,extWrapEnd)) goto fail;

    // SubjectPublicKeyInfo
    U spkiEnd=pos,bitEnd=pos,rsaEnd=pos;
    if(!rev_uint46(tbs,&pos,subjectPk->e,subjectPk->elen) ||
       !rev_uint46(tbs,&pos,subjectPk->n,subjectPk->nlen) ||
       !rev_tag46(tbs,&pos,0x30,rsaEnd) ||
       !rev_bitstr46(tbs,&pos,bitEnd) ||
       !rev_bytes46(tbs,&pos,algRsa,sizeof(algRsa)) ||
       !rev_tag46(tbs,&pos,0x30,spkiEnd)) goto fail;

    // subject, validity, issuer, sigAlg, serial, version, outer TBSCertificate
    if(!rev_bytes46(tbs,&pos,emptyDn,sizeof(emptyDn)) ||
       !rev_bytes46(tbs,&pos,validity,sizeof(validity)) ||
       !rev_bytes46(tbs,&pos,emptyDn,sizeof(emptyDn)) ||
       !rev_bytes46(tbs,&pos,algSha256Rsa,sizeof(algSha256Rsa)) ||
       !rev_u32_46(tbs,&pos,serial) ||
       !rev_bytes46(tbs,&pos,ver2,sizeof(ver2)) ||
       !rev_tag46(tbs,&pos,0x30,tbsCap)) goto fail;

    U tbsLen=tbsCap-pos;
    br_sha256_context hc;
    br_sha256_init(&hc);
    br_sha256_update(&hc,tbs+pos,tbsLen);
    br_sha256_out(&hc,digest);
    wipe46(&hc,sizeof(hc));
    if(!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256,digest,sizeof(digest),signerSk,sig)) goto fail;

    // Assemble signed Certificate right-to-left inside out[0..cap)
    U outPos=cap,sigBitEnd=outPos;
    if(!rev_bytes46(out,&outPos,sig,sizeof(sig)) ||
       !rev_bitstr46(out,&outPos,sigBitEnd) ||
       !rev_bytes46(out,&outPos,algSha256Rsa,sizeof(algSha256Rsa)) ||
       !rev_bytes46(out,&outPos,tbs+pos,tbsLen) ||
       !rev_tag46(out,&outPos,0x30,cap)) goto fail;

    U certLen=cap-outPos;
    memmove(out,out+outPos,certLen);
    wipe46(digest,sizeof(digest));
    wipe46(sig,sizeof(sig));
    wipe46(ski,sizeof(ski));
    wipe46(tbs,tbsCap);
    return certLen;
fail:
    wipe46(digest,sizeof(digest));
    wipe46(sig,sizeof(sig));
    wipe46(ski,sizeof(ski));
    wipe46(tbs,tbsCap);
    return 0;
}
