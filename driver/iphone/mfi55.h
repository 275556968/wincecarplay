// 5.5: DiPlay-style local offline MFi authentication identity.
// Loads identity.pk8 + certificate.p7b (P-256), verifies that the private key
// matches the certificate public key, and signs the phone's 32-byte challenge.
// No built-in Apple/DiPlay identity and no credential bytes in reports.
#pragma once

#define AUTH55_CERT_MAX 4096
#define AUTH55_PK8_MAX 2048
#define AUTH55_P7B_MAX 8192
#define AUTH55_MSG_MAX 512
#define AUTH55_LINK_MAX 1024
#define AUTH55_WAIT_MS 12000

extern const br_ec_impl br_ec_p256_m15;

#ifdef MFI55_LOAD
typedef struct { const B *p, *end; } MfiRd55;

static int mfi_rd55(MfiRd55 *r, U tag, const B **val, U *len) {
    if(r->p>=r->end) return 0;
    const B *p=r->p;
    if(*p++!=tag) return 0;
    if(p>=r->end) return 0;
    U b=*p++, n=0;
    if(b&0x80) {
        U k=b&0x7f;
        if(!k || k>2 || (U)(r->end-p)<k) return 0;
        while(k--) n=(n<<8)|*p++;
        if(n<128) return 0;
    } else n=b;
    if((U)(r->end-p)<n) return 0;
    *val=p; *len=n; r->p=p+n;
    return 1;
}

static int mfi_oid55(const B *p,U n,const B *want,U wn) {
    if(n!=wn) return 0;
    for(U i=0;i<wn;i++) if(p[i]!=want[i]) return 0;
    return 1;
}

static int mfi_int55(const B *p,U n,U *v) {
    if(!n || n>2) return 0;
    U x=0;
    for(U i=0;i<n;i++) x=(x<<8)|p[i];
    *v=x;
    return 1;
}

static int mfi_parse_ec_alg55(const B *alg,U n) {
    static const B ec[]={0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
    static const B p256[]={0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    MfiRd55 r={alg,alg+n};
    const B *v; U l;
    if(!mfi_rd55(&r,0x06,&v,&l) || !mfi_oid55(v,l,ec,sizeof(ec))) return 0;
    if(!mfi_rd55(&r,0x06,&v,&l) || !mfi_oid55(v,l,p256,sizeof(p256))) return 0;
    return r.p==r.end;
}

static int mfi_parse_pk8_55(const B *der,U n,B key[32]) {
    static const B n_order[32]={
        0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
        0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};
    MfiRd55 outer={der,der+n},r,inner,r2;
    const B *v,*priv,*scalar; U l,plen,version,iv;
    if(!mfi_rd55(&outer,0x30,&v,&l) || outer.p!=outer.end) return 0;
    r.p=v; r.end=v+l;
    if(!mfi_rd55(&r,0x02,&v,&l) || !mfi_int55(v,l,&version) || version>1) return 0;
    if(!mfi_rd55(&r,0x30,&v,&l) || !mfi_parse_ec_alg55(v,l)) return 0;
    if(!mfi_rd55(&r,0x04,&priv,&plen)) return 0;
    while(r.p<r.end) {
        U optTag=*r.p; const B *opt; U optLen;
        if(optTag!=0xa0 && optTag!=0x81) return 0;
        if(!mfi_rd55(&r,optTag,&opt,&optLen)) return 0;
    }
    if(!plen) return 0;
    inner.p=priv; inner.end=priv+plen;
    if(!mfi_rd55(&inner,0x30,&v,&l) || inner.p!=inner.end) return 0;
    r2.p=v; r2.end=v+l;
    if(!mfi_rd55(&r2,0x02,&v,&l) || !mfi_int55(v,l,&iv) || iv!=1) return 0;
    if(!mfi_rd55(&r2,0x04,&scalar,&l) || !l || l>32) return 0;
    for(U i=0;i<32;i++) key[i]=0;
    for(U i=0;i<l;i++) key[32-l+i]=scalar[i];
    // ECPrivateKey optional parameters [0] and publicKey [1].
    while(r2.p<r2.end) {
        const B *a; U al,atag=*r2.p;
        if(!mfi_rd55(&r2,atag,&a,&al)) return 0;
        if(atag==0xa0) {
            MfiRd55 pr={a,a+al}; const B *oid; U ol;
            static const B p256[]={0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
            if(!mfi_rd55(&pr,0x06,&oid,&ol) || !mfi_oid55(oid,ol,p256,sizeof(p256)) ||
               pr.p!=pr.end) return 0;
        } else if(atag==0xa1) {
            MfiRd55 pr={a,a+al}; const B *bs; U bl;
            if(!mfi_rd55(&pr,0x03,&bs,&bl) || pr.p!=pr.end || bl!=66 || bs[0]!=0 ||
               bs[1]!=4) return 0;
        } else return 0;
    }
    if(!r2.p || r2.end-r2.p!=0) return 0;
    // Reject zero and values not below the P-256 subgroup order.
    U nonzero=0;
    for(U i=0;i<32;i++) if(key[i]) nonzero=1;
    if(!nonzero) return 0;
    int ge=1;
    for(U i=0;i<32;i++) {
        if(key[i]<n_order[i]) { ge=0; break; }
        if(key[i]>n_order[i]) { ge=1; break; }
    }
    if(ge) return 0;
    return 1;
}

static int mfi_parse_cert_pub55(const B *der,U n,B pub[65]) {
    static const B ec[]={0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
    static const B p256[]={0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    MfiRd55 outer={der,der+n},cert,tbs,spki,alg;
    const B *v; U l;
    if(!mfi_rd55(&outer,0x30,&v,&l) || outer.p!=outer.end) return 0;
    cert.p=v; cert.end=v+l;
    if(!mfi_rd55(&cert,0x30,&v,&l)) return 0;
    tbs.p=v; tbs.end=v+l;
    if(!mfi_rd55(&cert,0x30,&v,&l)) return 0; // signatureAlgorithm
    if(!mfi_rd55(&cert,0x03,&v,&l)) return 0; // signatureValue
    if(cert.p!=cert.end) return 0;
    // Optional EXPLICIT version [0].
    if(tbs.p<tbs.end && *tbs.p==0xa0) {
        if(!mfi_rd55(&tbs,0xa0,&v,&l)) return 0;
    }
    for(U i=0;i<5;i++) {
        if(tbs.p>=tbs.end) return 0;
        U nextTag=*tbs.p;
        if(!mfi_rd55(&tbs,(U)nextTag,&v,&l)) return 0; // serial..subject
    }
    if(!mfi_rd55(&tbs,0x30,&v,&l)) return 0;
    spki.p=v; spki.end=v+l;
    if(!mfi_rd55(&spki,0x30,&v,&l)) return 0;
    alg.p=v; alg.end=v+l;
    const B *a; U al;
    if(!mfi_rd55(&alg,0x06,&a,&al) || !mfi_oid55(a,al,ec,sizeof(ec))) return 0;
    if(!mfi_rd55(&alg,0x06,&a,&al) || !mfi_oid55(a,al,p256,sizeof(p256))) return 0;
    if(alg.p!=alg.end) return 0;
    if(!mfi_rd55(&spki,0x03,&v,&l) || l!=66 || v[0]!=0 || v[1]!=4) return 0;
    if(spki.p!=spki.end) return 0;
    for(U i=0;i<65;i++) pub[i]=v[1+i];
    return 1;
}

static int mfi_parse_cert_file55(const B *file,U n,B certOut[],U certCap,U *certLen,B pub[65]) {
    static const B oidSigned[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02};
    MfiRd55 outer={file,file+n},r,ci,sd,setr;
    const B *v,*oid,*cv; U l,ol,cl,setLen;
    int ok=0;
    if(mfi_rd55(&outer,0x30,&v,&l) && outer.p==outer.end) {
        ci.p=v; ci.end=v+l;
        if(mfi_rd55(&ci,0x06,&oid,&ol) && mfi_oid55(oid,ol,oidSigned,sizeof(oidSigned)) &&
           mfi_rd55(&ci,0xa0,&v,&l)) {
            sd.p=v; sd.end=v+l;
            if(mfi_rd55(&sd,0x30,&v,&l)) {
                r.p=v; r.end=v+l;
                if(mfi_rd55(&r,0x02,&v,&l) && mfi_rd55(&r,0x31,&v,&l) &&
                   mfi_rd55(&r,0x30,&v,&l) && mfi_rd55(&r,0xa0,&v,&setLen)) {
                    setr.p=v; setr.end=v+setLen;
                    const B *start=setr.p;
                    if(mfi_rd55(&setr,0x30,&cv,&cl) && setr.p==setr.end) {
                        U total=(U)(setr.p-start);
                        if(total<=certCap && mfi_parse_cert_pub55(start,total,pub)) {
                            memcpy(certOut,start,total); *certLen=total; ok=1;
                        }
                    }
                }
            }
        }
    }
    if(ok) return 1;
    // Also accept a bare DER X.509 certificate.
    if(n<=certCap && mfi_parse_cert_pub55(file,n,pub)) {
        memcpy(certOut,file,n); *certLen=n; return 1;
    }
    return 0;
}

static int mfi55_parse_identity(const B *pk8,U pk8Len,const B *certFile,U certFileLen,
                                B *certOut,U certCap,U *certLen,B key[32]) {
    if(!mfi_parse_pk8_55(pk8,pk8Len,key)) return 0;
    B pub[65], computed[65];
    if(!mfi_parse_cert_file55(certFile,certFileLen,certOut,certCap,certLen,pub)) return 0;
    br_ec_private_key sk;
    br_ec_public_key pkk;
    sk.curve=BR_EC_secp256r1; sk.x=key; sk.xlen=32;
    U q=br_ec_compute_pub(&br_ec_p256_m15,&pkk,computed,&sk);
    if(q!=65) return 0;
    for(U i=0;i<65;i++) if(computed[i]!=pub[i] || computed[i]!=pkk.q[i]) return 0;
    return 1;
}
#endif

static int __attribute__((unused)) mfi55_sign(const B key[32],const B *challenge,U challengeLen,B sig[64]) {
    if(challengeLen!=32) return 0;
    br_ec_private_key sk;
    sk.curve=BR_EC_secp256r1; sk.x=(B*)key; sk.xlen=32;
    U n=br_ecdsa_i15_sign_raw(&br_ec_p256_m15,&br_sha256_vtable,challenge,&sk,sig);
    return n==64;
}

#ifdef MFI55_LOAD
static U mfi55_read_file(const C *path,B *buf,U cap,U *used) {
    U h=CreateFileW(path,0x80000000u,1,0,3,0x80u,0);
    if(h==0xffffffffu) return 1;
    U total=0, n=0, ok=1;
    while(total<cap) {
        if(!ReadFile(h,buf+total,cap-total,&n,0) || !n) break;
        total+=n;
    }
    if(total==cap) {
        B extra=0;
        if(ReadFile(h,&extra,1,&n,0) && n) ok=0;
    }
    if(ok && (U)(CloseHandle(h))!=1) ok=0;
    *used=total;
    return ok&&total?0:2;
}

static U __attribute__((unused)) mfi55_load_identity(B *cert,U certCap,U *certLen,B key[32]) {
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    static const C pk8Path[]=USB L"mfi-identity\\identity.pk8";
    static const C p7bPath[]=USB L"mfi-identity\\certificate.p7b";
#else
    static const C pk8Path[]=L"\\USB Disk\\CEProbe\\mfi-identity\\identity.pk8";
    static const C p7bPath[]=L"\\USB Disk\\CEProbe\\mfi-identity\\certificate.p7b";
#endif
    B pk8[AUTH55_PK8_MAX],p7b[AUTH55_P7B_MAX];
    U pk8Len=0,p7bLen=0,rc=1;
    *certLen=0;
    if(mfi55_read_file(pk8Path,pk8,sizeof(pk8),&pk8Len)) { rc=1; goto done; }
    if(mfi55_read_file(p7bPath,p7b,sizeof(p7b),&p7bLen)) { rc=2; goto done; }
    if(!mfi55_parse_identity(pk8,pk8Len,p7b,p7bLen,cert,certCap,certLen,key)) { rc=3; goto done; }
    rc=0;
done:
    wipe46(pk8,sizeof(pk8)); wipe46(p7b,sizeof(p7b));
    if(rc) { wipe46(key,32); *certLen=0; }
    return rc;
}
#ifdef NEXT671
static int mfi_is_pkcs7_55(const B *file,U n) {
    static const B oidSigned[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02};
    MfiRd55 outer={file,file+n},ci;
    const B *v,*oid; U l,ol;
    if(!mfi_rd55(&outer,0x30,&v,&l) || outer.p!=outer.end) return 0;
    ci.p=v; ci.end=v+l;
    if(!mfi_rd55(&ci,0x06,&oid,&ol) || !mfi_oid55(oid,ol,oidSigned,sizeof(oidSigned))) return 0;
    if(!mfi_rd55(&ci,0xa0,&v,&l)) return 0;
    return 1;
}

static U mfi_der_len_sz55(U len) {
    if(len<128) return 1;
    if(len<256) return 2;
    return 3;
}

static U mfi_der_put_tl55(B *p,B tag,U len) {
    p[0]=tag;
    if(len<128) { p[1]=(B)len; return 2; }
    if(len<256) { p[1]=0x81; p[2]=(B)len; return 3; }
    p[1]=0x82; p[2]=(B)(len>>8); p[3]=(B)(len&0xff); return 4;
}

static int mfi_wrap_pkcs7_55(const B *cert,U certLen,B *out,U outCap,U *outLen) {
    static const B oidSigned[]={0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02};
    static const B sdHead[]={0x02,0x01,0x01,0x31,0x00,0x30,0x0b,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01};
    static const B sdTail[]={0x31,0x00};
    if(!cert || !certLen || certLen>=65000 || !out || !outLen) return 0;
    U certsLen=1+mfi_der_len_sz55(certLen)+certLen;
    U sdBodyLen=(U)sizeof(sdHead)+certsLen+(U)sizeof(sdTail);
    U sdTlvLen=1+mfi_der_len_sz55(sdBodyLen)+sdBodyLen;
    U ctx0TlvLen=1+mfi_der_len_sz55(sdTlvLen)+sdTlvLen;
    U outerBodyLen=(U)sizeof(oidSigned)+ctx0TlvLen;
    U totalLen=1+mfi_der_len_sz55(outerBodyLen)+outerBodyLen;
    if(totalLen>outCap) return 0;
    U pos=0;
    pos+=mfi_der_put_tl55(out+pos,0x30,outerBodyLen);
    memcpy(out+pos,oidSigned,sizeof(oidSigned)); pos+=(U)sizeof(oidSigned);
    pos+=mfi_der_put_tl55(out+pos,0xa0,sdTlvLen);
    pos+=mfi_der_put_tl55(out+pos,0x30,sdBodyLen);
    memcpy(out+pos,sdHead,sizeof(sdHead)); pos+=(U)sizeof(sdHead);
    pos+=mfi_der_put_tl55(out+pos,0xa0,certLen);
    memcpy(out+pos,cert,certLen); pos+=certLen;
    memcpy(out+pos,sdTail,sizeof(sdTail)); pos+=(U)sizeof(sdTail);
    *outLen=pos;
    return pos==totalLen;
}
#endif
#ifdef NEXT670
static U mfi55_load_identity_p7b(B *cert,U certCap,U *certLen,B *p7bOut,U p7bCap,U *p7bOutLen,B key[32]) {
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    static const C pk8Path[]=USB L"mfi-identity\\identity.pk8";
    static const C p7bPath[]=USB L"mfi-identity\\certificate.p7b";
#else
    static const C pk8Path[]=L"\\USB Disk\\CEProbe\\mfi-identity\\identity.pk8";
    static const C p7bPath[]=L"\\USB Disk\\CEProbe\\mfi-identity\\certificate.p7b";
#endif
    B pk8[AUTH55_PK8_MAX],p7b[AUTH55_P7B_MAX];
    U pk8Len=0,p7bLen=0,rc=1;
    *certLen=0; *p7bOutLen=0;
    if(mfi55_read_file(pk8Path,pk8,sizeof(pk8),&pk8Len)) { rc=1; goto done; }
    if(mfi55_read_file(p7bPath,p7b,sizeof(p7b),&p7bLen)) { rc=2; goto done; }
    if(!mfi55_parse_identity(pk8,pk8Len,p7b,p7bLen,cert,certCap,certLen,key)) { rc=3; goto done; }
    if(p7bOut && p7bLen>0) {
#ifdef NEXT671
        if(mfi_is_pkcs7_55(p7b,p7bLen)) {
            if(p7bLen<=p7bCap) { memcpy(p7bOut,p7b,p7bLen); *p7bOutLen=p7bLen; }
        } else {
            mfi_wrap_pkcs7_55(cert,*certLen,p7bOut,p7bCap,p7bOutLen);
        }
#else
        if(p7bLen<=p7bCap) {
            memcpy(p7bOut,p7b,p7bLen);
            *p7bOutLen=p7bLen;
        }
#endif
    }
    rc=0;
done:
    wipe46(pk8,sizeof(pk8)); wipe46(p7b,sizeof(p7b));
    if(rc) { wipe46(key,32); *certLen=0; *p7bOutLen=0; }
    return rc;
}
#endif
#endif
