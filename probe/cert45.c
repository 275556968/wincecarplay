// In-memory, offline ONLY. Tests BearSSL RSA-2048 keygen, dynamic X.509 DER signing,
// WinCE crypt32 parsing, and mutual TLS 1.2 without phone, USB driver, or persistence.
#include "bearssl.h"
typedef unsigned int U;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#include "usb.h"
#define CAP L"CEProbe 4.5  /  本地 RSA 密钥与证书自检"
#define REPORT_PATTERN L"CT00.TXT"
#include "local_report.h"
#include "fixture45.h"
#include "freestanding43.h"
#include "x509_der45.h"
#define BIN(a) (B *)(a),sizeof(a)
static const br_rsa_private_key devKey={2048,BIN(devp),BIN(devq),BIN(devdmp1),BIN(devdmq1),BIN(deviqmp)};
static struct {
    br_ssl_client_context c;
    br_ssl_server_context s;
    br_x509_minimal_context xc,xs;
    br_hmac_drbg_context drbg;
    br_rsa_private_key rootSk,hostSk;
    br_rsa_public_key rootPk,hostPk,devPk;
    br_x509_trust_anchor rootTa;
    br_x509_certificate hostChain,devChain;
    B rootPriv[BR_RSA_KBUF_PRIV_SIZE(2048)];
    B rootPub[BR_RSA_KBUF_PUB_SIZE(2048)];
    B hostPriv[BR_RSA_KBUF_PRIV_SIZE(2048)];
    B hostPub[BR_RSA_KBUF_PUB_SIZE(2048)];
    B devPubCopy[300];
    B rootDn[64];
    B rootDer[1280],hostDer[1280],devDer[1280];
    B inout[2][BR_SSL_BUFSIZE_BIDI];
    B seed[64];
} state;
_Static_assert(sizeof(devPubPkcs1)<=sizeof(state.devPubCopy),"devPubCopy size");
static br_ssl_engine_context *const client=&state.c.eng,*const server=&state.s.eng;
static U begin,tlsStart,turns,phase,providerErr,c32Err;
static U rootBits,hostBits,devBits,rootDerLen,hostDerLen,devDerLen,c32Parsed,tlsOK,closedOK;
static U msRoot,msHost,msCert,msTls;

static U seed_rng(void) {
    U (*acq)(U*,const C*,const C*,U,U)=proc(core,L"CryptAcquireContextW");
    U (*rng)(U,U,B*)=proc(core,L"CryptGenRandom");
    U (*release)(U,U)=proc(core,L"CryptReleaseContext");
    if(!acq || !rng || !release) { providerErr=BAD; return 0; }
    U h=0;
    if(!acq(&h,0,0,24,0xf0000000u)) { providerErr=GetLastError(); return 0; }
    U ok=rng(h,64,state.seed);
    if(!ok) providerErr=GetLastError();
    if(!release(h,0)) cleanup|=1;
    if(!ok || cleanup || equal(state.seed,state.seed+32,32)) return 0;
    br_hmac_drbg_init(&state.drbg,&br_sha256_vtable,state.seed,64);
    wipe(state.seed,64);
    return 1;
}

static U check_crypt32(void) {
    load=proc(core,L"LoadLibraryW");
    unload=proc(core,L"FreeLibrary");
    if(!load || !unload) { c32Err=BAD; return 0; }
    U lib=load(L"\\Windows\\crypt32.dll");
    if(!lib) { c32Err=GetLastError(); return 0; }
    U (*parse)(U,const B*,U)=proc(lib,L"CertCreateCertificateContext");
    U (*release)(U)=proc(lib,L"CertFreeCertificateContext");
    if(!parse || !release) {
        c32Err=BAD;
        if(!unload(lib)) cleanup|=4;
        return 0;
    }
    const B *ders[3]={state.rootDer,state.hostDer,state.devDer};
    const U lens[3]={rootDerLen,hostDerLen,devDerLen};
    for(U i=0;i<3;i++) {
        U ctx=parse(1,ders[i],lens[i]);
        if(!ctx) { if(!c32Err) c32Err=GetLastError(); }
        else {
            c32Parsed++;
            if(!release(ctx)) cleanup|=2;
        }
    }
    if(!unload(lib)) cleanup|=4;
    return c32Parsed==3 && !cleanup;
}

static void config(br_ssl_engine_context *e,br_x509_minimal_context *x,U side) {
    static const uint16_t suites[]={BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
    br_ssl_engine_set_versions(e,BR_TLS12,BR_TLS12);
    br_ssl_engine_set_suites(e,suites,1);
    br_ssl_engine_set_ec(e,&br_ec_p256_m15);
    br_ssl_engine_set_hash(e,br_sha256_ID,&br_sha256_vtable);
    br_ssl_engine_set_prf_sha256(e,&br_tls12_sha256_prf);
    br_ssl_engine_set_default_aes_gcm(e);
    br_ssl_engine_set_rsavrfy(e,br_rsa_i31_pkcs1_vrfy);
    br_x509_minimal_init(x,&br_sha256_vtable,&state.rootTa,1);
    br_x509_minimal_set_rsa(x,br_rsa_i31_pkcs1_vrfy);
    br_x509_minimal_set_hash(x,br_sha256_ID,&br_sha256_vtable);
    // Fixed sample time inside [2020-01-01 .. 2040-01-01]. Never used with real peers.
    br_x509_minimal_set_time(x,740000,0);
    br_ssl_engine_set_x509(e,&x->vtable);
    br_ssl_engine_set_buffer(e,state.inout[side],sizeof(state.inout[side]),1);
    br_ssl_engine_inject_entropy(e,state.seed+side*32,32);
}

static U minU(U a,U b) { return a<b?a:b; }
static U pump(br_ssl_engine_context *a,br_ssl_engine_context *b) {
    size_t na,nb;
    B *src=br_ssl_engine_sendrec_buf(a,&na);
    B *dst=br_ssl_engine_recvrec_buf(b,&nb);
    if(!src || !dst || !na || !nb) return 0;
    U n=minU(512,minU(na,nb));
    memcpy(dst,src,n);
    br_ssl_engine_sendrec_ack(a,n);
    br_ssl_engine_recvrec_ack(b,n);
    return 1;
}

static U step(void) {
    if(++turns>512 || GetTickCount()-tlsStart>30000) return 0;
    U sent=pump(client,server);
    return pump(server,client) || sent;
}

static U ready(br_ssl_engine_context *e) {
    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(e,&sp);
    U ok=sp.version==BR_TLS12 && sp.cipher_suite==BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    wipe((B*)&sp,sizeof(sp));
    return ok;
}

static B expected(U n,U pos) {
    if(pos<4) return (B)(n>>(24-8*pos));
    return (B)(n+pos*29);
}

static U exchange(br_ssl_engine_context *from,br_ssl_engine_context *to,U n) {
    U sent=0,read=0,total=n+4;
    while(read<total) {
        size_t avail;
        B *buf=br_ssl_engine_sendapp_buf(from,&avail);
        if(sent<total && buf && avail) {
            U chunk=minU(total-sent,minU(473,avail));
            for(U i=0;i<chunk;i++) buf[i]=expected(n,sent+i);
            br_ssl_engine_sendapp_ack(from,chunk);
            br_ssl_engine_flush(from,0);
            sent+=chunk;
        }
        buf=br_ssl_engine_recvapp_buf(to,&avail);
        if(buf && avail) {
            if(avail>total-read) return 0;
            for(U i=0;i<avail;i++) if(buf[i]!=expected(n,read+i)) return 0;
            read+=avail;
            br_ssl_engine_recvapp_ack(to,avail);
            if(read==total) break;
        }
        if(!step()) return 0;
    }
    return sent==total;
}

static U exercise(void) {
    phase=1;
    if(!seed_rng()) return 0;

    phase=2;
    U t1=GetTickCount();
    if(!br_rsa_i31_keygen(&state.drbg.vtable,&state.rootSk,state.rootPriv,
                          &state.rootPk,state.rootPub,2048,65537) ||
       state.rootSk.n_bitlen!=2048 || state.rootPk.nlen!=256) {
        msRoot=GetTickCount()-t1;
        return 0;
    }
    rootBits=state.rootSk.n_bitlen;
    msRoot=GetTickCount()-t1;

    phase=3;
    U t2=GetTickCount();
    if(!br_rsa_i31_keygen(&state.drbg.vtable,&state.hostSk,state.hostPriv,
                          &state.hostPk,state.hostPub,2048,65537) ||
       state.hostSk.n_bitlen!=2048 || state.hostPk.nlen!=256) {
        msHost=GetTickCount()-t2;
        return 0;
    }
    hostBits=state.hostSk.n_bitlen;
    msHost=GetTickCount()-t2;

    phase=4;
    U t3=GetTickCount();
    memcpy(state.devPubCopy,devPubPkcs1,sizeof(devPubPkcs1));
#ifdef CERT45_BAD_DEVPUB
    state.devPubCopy[0]^=1;
#endif
    if(!parse_pkcs1_pub45(state.devPubCopy,sizeof(devPubPkcs1),&state.devPk)) {
        msCert=GetTickCount()-t3;
        return 0;
    }
    devBits=state.devPk.nlen*8;
    U rootDnLen=build_name_cn45(state.rootDn,sizeof(state.rootDn),"CEProbe Offline Root");
    rootDerLen=sign_x509_45(state.rootDer,sizeof(state.rootDer),1,
                            "CEProbe Offline Root","CEProbe Offline Root",0,1,
                            &state.rootPk,&state.rootSk);
    hostDerLen=sign_x509_45(state.hostDer,sizeof(state.hostDer),2,
                            "CEProbe Offline Root","CEProbe Host","host.invalid",0,
                            &state.hostPk,&state.rootSk);
    devDerLen=sign_x509_45(state.devDer,sizeof(state.devDer),3,
                           "CEProbe Offline Root","CEProbe Device","device.invalid",0,
                           &state.devPk,&state.rootSk);
    msCert=GetTickCount()-t3;
    if(!rootDnLen || !rootDerLen || !hostDerLen || !devDerLen) return 0;

    phase=5;
    if(!check_crypt32()) return 0;

    phase=6;
    tlsStart=GetTickCount();
#ifdef CERT45_TAMPER_CERT
    state.devDer[devDerLen-1]^=1;
#endif
    state.rootTa.dn.data=state.rootDn;
    state.rootTa.dn.len=rootDnLen;
    state.rootTa.flags=BR_X509_TA_CA;
    state.rootTa.pkey.key_type=BR_KEYTYPE_RSA;
    state.rootTa.pkey.key.rsa=state.rootPk;
    state.hostChain.data=state.hostDer; state.hostChain.data_len=hostDerLen;
    state.devChain.data=state.devDer; state.devChain.data_len=devDerLen;

    br_hmac_drbg_generate(&state.drbg,state.seed,64);
    br_ssl_client_zero(&state.c);
    br_ssl_server_zero(&state.s);
    config(client,&state.xc,0);
    config(server,&state.xs,1);
    wipe(state.seed,sizeof(state.seed));
    br_ssl_client_set_single_rsa(&state.c,&state.hostChain,1,&state.hostSk,br_rsa_i31_pkcs1_sign);
    br_ssl_server_set_single_rsa(&state.s,&state.devChain,1,&devKey,BR_KEYTYPE_SIGN,0,br_rsa_i31_pkcs1_sign);
    br_ssl_server_set_trust_anchor_names_alt(&state.s,&state.rootTa,1);
    if(!br_ssl_server_reset(&state.s) ||
#ifdef CERT45_WRONG_SAN
       !br_ssl_client_reset(&state.c,"other.invalid",0)) {
#else
       !br_ssl_client_reset(&state.c,"device.invalid",0)) {
#endif
        msTls=GetTickCount()-tlsStart;
        return 0;
    }
    while(!(br_ssl_engine_current_state(client)&br_ssl_engine_current_state(server)&BR_SSL_SENDAPP))
        if(!step()) { msTls=GetTickCount()-tlsStart; return 0; }
    if(!ready(client) || !ready(server)) { msTls=GetTickCount()-tlsStart; return 0; }
    tlsOK=1;
    if(!exchange(client,server,914) || !exchange(server,client,4092)) {
        msTls=GetTickCount()-tlsStart;
        return 0;
    }
    br_ssl_engine_close(client);
    while(!(br_ssl_engine_current_state(client)&br_ssl_engine_current_state(server)&BR_SSL_CLOSED))
        if(!step()) { msTls=GetTickCount()-tlsStart; return 0; }
    msTls=GetTickCount()-tlsStart;
    if(br_ssl_engine_last_error(client) || br_ssl_engine_last_error(server)) return 0;
    closedOK=1;
    phase=7;
    return 1;
}

int entry(void) {
    U n=GetModuleFileNameW(0,path,COUNT(path));
    if(!n || n>=COUNT(path)) { show(L"无法核对路径，未测试。"); return 0; }
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) { show(L"请从原 U 盘的 CEProbe 目录运行。"); return 0; }
    if(MessageBoxW(0,
        L"停车后运行本地 RSA 密钥与证书自检？\r\n"
        L"保持供电，全程保留 U 盘，不接手机。\r\n"
        L"将生成两组 2048 位临时密钥并签发测试证书，\r\n"
        L"可能需要数秒至数十秒，期间请勿拔盘或断电。\r\n"
        L"仅在内存验证，不安装证书，不联网。选是开始，选否退出。",
        CAP,0x40104)!=6) return 0;
    core=GetModuleHandleW(L"coredll.dll");
    flush=proc(core,L"FlushFileBuffers");
    if(!flush) { show(L"缺少写盘接口，未测试。请拍照。"); return 0; }
    begin=GetTickCount();
    U ok=exercise();
    U elapsed=GetTickCount()-begin;
    put(0xfeff); add(L"CEProbe 4.5 / offline RSA-2048 keygen and X.509 cert self-test\r\n");
    field(L"phase",phase); field(L" providerErr",providerErr);
    field(L" c32Err",c32Err);
    field(L" clientErr",phase>=6?br_ssl_engine_last_error(client):0);
    field(L" serverErr",phase>=6?br_ssl_engine_last_error(server):0);
    field(L" cleanup",cleanup); nl();
    field(L"rootBits",rootBits); field(L" hostBits",hostBits); field(L" devBits",devBits);
    field(L" rootDer",rootDerLen); field(L" hostDer",hostDerLen); field(L" devDer",devDerLen); nl();
    field(L"c32Parsed",c32Parsed); field(L" tls12",tlsOK);
    field(L" c2s",phase>=7?914:0); field(L" s2c",phase>=7?4092:0);
    field(L" closed",ok); nl();
    field(L"rootMs",msRoot); field(L" hostMs",msHost); field(L" certMs",msCert);
    field(L" tlsMs",msTls); field(L" elapsedMs",elapsed);
    add(L"\r\n[END]\r\n");
    wipe((B*)&state,sizeof(state));
    if(!save()) { show(L"报告写入或核对失败，请拍照。点确定退出。"); return 0; }
    used=0;
    if(cleanup) add(L"资源释放异常，请拍照。");
    else if(ok) add(L"本地 RSA-2048 密钥生成、证书签发与 TLS 1.2 自检通过。");
    else add(L"本地测试未通过，带回报告即可。");
    add(L"\r\n已保存并核对 "); add(fileName+COUNT(USB)-1);
    add(L"\r\n点确定退出，无需重测。"); put(0); show(report);
    return 0;
}
