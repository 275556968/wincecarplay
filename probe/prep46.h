// User-mode pre-generation for CEProbe 4.6 before enabling USB matching.
// Runs before attaching iPhone (~20s on WinCE ARM for 2 x RSA-2048 keys).
// Freestanding, zero .data, all sensitive secrets wiped before report/exit.
#pragma once
#include "bearssl.h"
#include "freestanding43.h"
#include "x509_lockdown46.h"
#ifdef MFI55
#define MFI55_LOAD
#include "../driver/iphone/mfi55.h"
#endif

static struct {
    br_hmac_drbg_context drbg;
    br_rsa_private_key rootSk,hostSk;
    br_rsa_public_key rootPk,hostPk;
    B rootPriv[BR_RSA_KBUF_PRIV_SIZE(2048)];
    B rootPub[BR_RSA_KBUF_PUB_SIZE(2048)];
    B hostPriv[BR_RSA_KBUF_PRIV_SIZE(2048)];
    B hostPub[BR_RSA_KBUF_PUB_SIZE(2048)];
    B rootDer[1024],hostDer[1024],tbs[1280],seed[64];
    Pair46Pre pre;
} prep46;

static U prepTickPhase46,prepDone46,prepFail46;
static U prepRootBits46,prepRootMs46,prepHostMs46,prepCertMs46,prepProvErr46;
static U prepRootDerLen46,prepHostDerLen46,preWiped46;
#ifdef MFI55
static U prepAuthReady55,prepAuthErr55,prepAuthCertLen55;
#ifdef V1AUTH59
static void prep55_auth(void);
static U prep59AuthLoaded;
// Load while the U disk is still present; the keygen phase runs after the
// user has removed it and cannot read \USB Disk\CEProbe\mfi-identity.
static void prep59_auth_early(void) {
    if(prep59AuthLoaded) return;
    prep59AuthLoaded=1;
    prep55_auth();
}
#endif
static void prep55_auth(void) {
    B cert[AUTH55_CERT_MAX],key[32];
#ifdef NEXT670
    B p7b[AUTH55_CERT_MAX];
    U certLen=0,p7bLen=0,rc=mfi55_load_identity_p7b(cert,sizeof(cert),&certLen,p7b,sizeof(p7b),&p7bLen,key);
#else
    U certLen=0,rc=mfi55_load_identity(cert,sizeof(cert),&certLen,key);
#endif
    prepAuthErr55=rc;
    prepAuthCertLen55=rc?0:certLen;
    prepAuthReady55=!rc;
    if(!rc) {
        prep46.pre.authReady=1;
        prep46.pre.authErr=0;
        prep46.pre.authCertLen=certLen;
        memcpy(prep46.pre.authCert,cert,certLen);
        memcpy(prep46.pre.authKey,key,32);
#ifdef NEXT670
        prep46.pre.authP7bLen=p7bLen;
        if(p7bLen) memcpy(prep46.pre.authP7b,p7b,p7bLen);
#endif
    } else {
        prep46.pre.authReady=0;
        prep46.pre.authErr=rc;
        prep46.pre.authCertLen=0;
#ifdef NEXT670
        prep46.pre.authP7bLen=0;
#endif
    }
#ifdef NEXT670
    wipe46(p7b,sizeof(p7b));
#endif
    wipe46(cert,sizeof(cert));
    wipe46(key,32);
}
#endif

static void prep46_wipe_all(void) {
    wipe46(&prep46,sizeof(prep46));
}

static U prep46_equal(const B *a,const B *b,U n) {
    for(U i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}

static U prep46_seed(void) {
    U (*acq)(U*,const C*,const C*,U,U)=find(L"CryptAcquireContextW");
    U (*rng)(U,U,B*)=find(L"CryptGenRandom");
    U (*rel)(U,U)=find(L"CryptReleaseContext");
    if(!acq || !rng || !rel) { prepProvErr46=BAD; return 0; }
    U h=0;
    if(!acq(&h,0,0,24,0xf0000000u)) { prepProvErr46=GetLastError(); return 0; }
    U ok=rng(h,sizeof(prep46.seed),prep46.seed);
    if(!ok) prepProvErr46=GetLastError();
    if(!rel(h,0)) { if(!prepProvErr46) prepProvErr46=GetLastError(); ok=0; }
    if(!ok || all_zero46(prep46.seed,sizeof(prep46.seed)) ||
       prep46_equal(prep46.seed,prep46.seed+32,32)) return 0;
    br_hmac_drbg_init(&prep46.drbg,&br_sha256_vtable,prep46.seed,sizeof(prep46.seed));
    wipe46(prep46.seed,sizeof(prep46.seed));
    return 1;
}

static void prep46_uuid(br_hmac_drbg_context *rng,B *out40) {
    static const char hex[]="0123456789ABCDEF";
    B rnd[16];
    br_hmac_drbg_generate(rng,rnd,sizeof(rnd));
    rnd[6]=(rnd[6]&0x0f)|0x40;
    rnd[8]=(rnd[8]&0x3f)|0x80;
    U p=0;
    for(U i=0;i<16;i++) {
        if(i==4 || i==6 || i==8 || i==10) out40[p++]='-';
        out40[p++]=(B)hex[rnd[i]>>4];
        out40[p++]=(B)hex[rnd[i]&15];
    }
    out40[p]=0;
    wipe46(rnd,sizeof(rnd));
}

static U prep46_step1(void) {
    prepDone46=prepFail46=0;
    prepRootBits46=prepRootMs46=prepHostMs46=prepCertMs46=prepProvErr46=0;
    prepRootDerLen46=prepHostDerLen46=preWiped46=0;
#ifdef V1AUTH59
    U authReady=prep46.pre.authReady,authErr=prep46.pre.authErr,authLen=prep46.pre.authCertLen;
    B savedCert[AUTH55_CERT_MAX],savedKey[32];
#ifdef NEXT672
    U authP7bLen=prep46.pre.authP7bLen;
    static B savedP7b[AUTH55_CERT_MAX];
#endif
    if(authReady==1 && authLen>=64 && authLen<=sizeof(savedCert)) {
        memcpy(savedCert,prep46.pre.authCert,authLen);
        memcpy(savedKey,prep46.pre.authKey,32);
#ifdef NEXT672
        if(authP7bLen>=64 && authP7bLen<=sizeof(savedP7b))
            memcpy(savedP7b,prep46.pre.authP7b,authP7bLen);
        else
            authP7bLen=0;
#endif
    }
#elif defined(MFI55)
    prepAuthReady55=prepAuthErr55=prepAuthCertLen55=0;
#endif
    prep46_wipe_all();
#ifdef V1AUTH59
    if(authReady==1 && authLen>=64 && authLen<=sizeof(savedCert)) {
        prep46.pre.authReady=1;
        prep46.pre.authErr=0;
        prep46.pre.authCertLen=authLen;
        memcpy(prep46.pre.authCert,savedCert,authLen);
        memcpy(prep46.pre.authKey,savedKey,32);
#ifdef NEXT672
        prep46.pre.authP7bLen=authP7bLen;
        if(authP7bLen) memcpy(prep46.pre.authP7b,savedP7b,authP7bLen);
#endif
        prepAuthReady55=1; prepAuthErr55=0; prepAuthCertLen55=authLen;
    } else {
        prep46.pre.authReady=0;
        prep46.pre.authErr=authErr?authErr:1;
        prep46.pre.authCertLen=0;
#ifdef NEXT672
        prep46.pre.authP7bLen=0;
#endif
        prepAuthReady55=0; prepAuthErr55=authErr?authErr:1; prepAuthCertLen55=0;
    }
#ifdef NEXT672
    wipe46(savedP7b,sizeof(savedP7b));
#endif
    wipe46(savedCert,sizeof(savedCert));
    wipe46(savedKey,sizeof(savedKey));
#elif defined(MFI55)
    prep55_auth();
#endif
    if(!prep46_seed()) { prep46_wipe_all(); return 0; }
    prep46_uuid(&prep46.drbg,prep46.pre.hostId);
    prep46_uuid(&prep46.drbg,prep46.pre.systemBuid);
    br_hmac_drbg_generate(&prep46.drbg,prep46.pre.tlsSeed,sizeof(prep46.pre.tlsSeed));
    U t1=GetTickCount();
    if(!br_rsa_i31_keygen(&prep46.drbg.vtable,&prep46.rootSk,prep46.rootPriv,
                          &prep46.rootPk,prep46.rootPub,2048,65537) ||
       prep46.rootSk.n_bitlen!=2048 || prep46.rootPk.nlen!=256) {
        prepRootMs46=GetTickCount()-t1;
        prep46_wipe_all();
        return 0;
    }
    prepRootMs46=GetTickCount()-t1;
    prepRootBits46=prep46.rootSk.n_bitlen;
    return 1;
}

static U prep46_step2(void) {
    U t2=GetTickCount();
    if(!br_rsa_i31_keygen(&prep46.drbg.vtable,&prep46.hostSk,prep46.hostPriv,
                          &prep46.hostPk,prep46.hostPub,2048,65537) ||
       prep46.hostSk.n_bitlen!=2048 || prep46.hostPk.nlen!=256) {
        prepHostMs46=GetTickCount()-t2;
        prep46_wipe_all();
        return 0;
    }
    prepHostMs46=GetTickCount()-t2;

    U t3=GetTickCount();
    U rootLen=sign_lockdown_x509_46(prep46.rootDer,sizeof(prep46.rootDer),prep46.tbs,sizeof(prep46.tbs),
                                    1,0,&prep46.rootPk,&prep46.rootSk);
    U hostLen=sign_lockdown_x509_46(prep46.hostDer,sizeof(prep46.hostDer),prep46.tbs,sizeof(prep46.tbs),
                                    2,1,&prep46.hostPk,&prep46.rootSk);
    prepCertMs46=GetTickCount()-t3;

    wipe46(&prep46.hostSk,sizeof(prep46.hostSk));
    wipe46(&prep46.hostPk,sizeof(prep46.hostPk));
    wipe46(prep46.hostPriv,sizeof(prep46.hostPriv));
    wipe46(prep46.hostPub,sizeof(prep46.hostPub));
    wipe46(&prep46.drbg,sizeof(prep46.drbg));

    if(rootLen<100 || rootLen>sizeof(prep46.pre.rootDer) ||
       hostLen<100 || hostLen>sizeof(prep46.pre.hostDer)) {
        prep46_wipe_all();
        return 0;
    }

    const br_rsa_private_key *sk=&prep46.rootSk;
    const br_rsa_public_key *pk=&prep46.rootPk;
    if(!sk->plen || sk->plen>256 || !sk->qlen || sk->qlen>256 ||
       !sk->dplen || sk->dplen>256 || !sk->dqlen || sk->dqlen>256 ||
       !sk->iqlen || sk->iqlen>256 ||
       sk->plen+sk->qlen+sk->dplen+sk->dqlen+sk->iqlen>sizeof(prep46.pre.rootPriv) ||
       pk->nlen!=256 || !pk->elen || pk->elen>4 ||
       pk->nlen+pk->elen>sizeof(prep46.pre.rootPub)) {
        prep46_wipe_all();
        return 0;
    }

    Pair46Pre *pre=&prep46.pre;
    pre->rootBits=2048;
    pre->rootMs=prepRootMs46;
    pre->hostMs=prepHostMs46;
    pre->prepCertMs=prepCertMs46;
    pre->provErr=prepProvErr46;
    pre->rootDerLen=rootLen;
    pre->hostDerLen=hostLen;
    pre->plen=(U)sk->plen; pre->qlen=(U)sk->qlen;
    pre->dpLen=(U)sk->dplen; pre->dqLen=(U)sk->dqlen; pre->iqLen=(U)sk->iqlen;
    pre->nlen=(U)pk->nlen; pre->elen=(U)pk->elen;

    U off=0;
    memcpy(pre->rootPriv+off,sk->p,sk->plen); off+=(U)sk->plen;
    memcpy(pre->rootPriv+off,sk->q,sk->qlen); off+=(U)sk->qlen;
    memcpy(pre->rootPriv+off,sk->dp,sk->dplen); off+=(U)sk->dplen;
    memcpy(pre->rootPriv+off,sk->dq,sk->dqlen); off+=(U)sk->dqlen;
    memcpy(pre->rootPriv+off,sk->iq,sk->iqlen);
    memcpy(pre->rootPub,pk->n,pk->nlen);
    memcpy(pre->rootPub+pk->nlen,pk->e,pk->elen);
    memcpy(pre->rootDer,prep46.rootDer,rootLen);
    memcpy(pre->hostDer,prep46.hostDer,hostLen);
    pre->ready=1;

    prepRootDerLen46=rootLen;
    prepHostDerLen46=hostLen;
    prepDone46=1;

    wipe46(&prep46.rootSk,sizeof(prep46.rootSk));
    wipe46(&prep46.rootPk,sizeof(prep46.rootPk));
    wipe46(prep46.rootPriv,sizeof(prep46.rootPriv));
    wipe46(prep46.rootPub,sizeof(prep46.rootPub));
    wipe46(prep46.rootDer,sizeof(prep46.rootDer));
    wipe46(prep46.hostDer,sizeof(prep46.hostDer));
    return 1;
}
