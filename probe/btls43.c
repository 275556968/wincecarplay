// In-memory, offline ONLY. Deterministic fixture keys are publicly reproducible.
#include "bearssl.h"
typedef unsigned int U;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#include "usb.h"
#define CAP L"CEProbe 4.3  /  本地 TLS 1.2 收发"
#define REPORT_PATTERN L"BT00.TXT"
#include "local_report.h"
#include "fixture43.h"
#include "freestanding43.h"
#define BIN(a) (B *)(a),sizeof(a)
#define KEY(k) {2048,BIN(k##p),BIN(k##q),BIN(k##dmp1),BIN(k##dmq1),BIN(k##iqmp)}
static const br_rsa_private_key clientKey=KEY(client),serverKey=KEY(server);
static const br_x509_certificate cchain={BIN(clientDer)},schain={BIN(serverDer)};
static const br_x509_trust_anchor root={
    {BIN(issuer)},BR_X509_TA_CA,{BR_KEYTYPE_RSA,{.rsa={BIN(rootN),BIN(rootE)}}}
};
static struct {
    br_ssl_client_context c;
    br_ssl_server_context s;
    br_x509_minimal_context xc,xs;
    B inout[2][BR_SSL_BUFSIZE_BIDI];
    B seed[64];
} state;
static br_ssl_engine_context *const client=&state.c.eng,*const server=&state.s.eng;
static U begin,turns,wire[2],phase,providerErr,msHello,msData;
static U seed(void) {
    U (*acq)(U*,const C*,const C*,U,U)=proc(core,L"CryptAcquireContextW");
    U (*rng)(U,U,B*)=proc(core,L"CryptGenRandom");
    U (*release)(U,U)=proc(core,L"CryptReleaseContext");
    if(!acq || !rng || !release) {providerErr=BAD; return 0;}
    U h=0;
    if(!acq(&h,0,0,24,0xf0000000u)) {providerErr=GetLastError(); return 0;}
    U ok=rng(h,64,state.seed);
    if(!ok) providerErr=GetLastError();
    if(!release(h,0)) cleanup=1;
    return ok && !cleanup && !equal(state.seed,state.seed+32,32);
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
    br_x509_minimal_init(x,&br_sha256_vtable,&root,1);
    br_x509_minimal_set_rsa(x,br_rsa_i31_pkcs1_vrfy);
    br_x509_minimal_set_hash(x,br_sha256_ID,&br_sha256_vtable);
    // Fixed sample time inside the validity range. Never used with real peers.
    br_x509_minimal_set_time(x,740000,0);
    br_ssl_engine_set_x509(e,&x->vtable);
    br_ssl_engine_set_buffer(e,state.inout[side],sizeof(state.inout[side]),1);
    br_ssl_engine_inject_entropy(e,state.seed+side*32,32);
}
static U minU(U a,U b) {return a<b?a:b;}
static U pump(br_ssl_engine_context *a,br_ssl_engine_context *b,U side) {
    size_t na,nb;
    B *src=br_ssl_engine_sendrec_buf(a,&na);
    B *dst=br_ssl_engine_recvrec_buf(b,&nb);
    if(!src || !dst || !na || !nb) return 0;
    U n=minU(512,minU(na,nb));
    memcpy(dst,src,n);
#ifdef BT43_CORRUPT
    if(phase==4 && !side) dst[n-1]^=1;
#endif
    br_ssl_engine_sendrec_ack(a,n);
    br_ssl_engine_recvrec_ack(b,n);
    wire[side]+=n;
    return 1;
}
static U step(void) {
    if(++turns>512 || GetTickCount()-begin>30000) return 0;
    U sent=pump(client,server,0);
    return pump(server,client,1) || sent;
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
    if(!seed()) return 0;
    phase=2;
    br_ssl_client_zero(&state.c);
    br_ssl_server_zero(&state.s);
    config(client,&state.xc,0); config(server,&state.xs,1);
    wipe(state.seed,sizeof(state.seed));
#ifndef BT43_NOCLIENT
    br_ssl_client_set_single_rsa(&state.c,&cchain,1,&clientKey,br_rsa_i31_pkcs1_sign);
#endif
    br_ssl_server_set_single_rsa(&state.s,&schain,1,&serverKey,BR_KEYTYPE_SIGN,0,br_rsa_i31_pkcs1_sign);
    br_ssl_server_set_trust_anchor_names_alt(&state.s,&root,1);
    if(!br_ssl_server_reset(&state.s) ||
#ifdef BT43_WRONGNAME
       !br_ssl_client_reset(&state.c,"other.invalid",0)) return 0;
#else
       !br_ssl_client_reset(&state.c,"server.invalid",0)) return 0;
#endif
    phase=3;
    while(!(br_ssl_engine_current_state(client)&br_ssl_engine_current_state(server)&BR_SSL_SENDAPP))
        if(!step()) return 0;
    if(!ready(client) || !ready(server)) return 0;
    msHello=GetTickCount()-begin;
    phase=4;
    if(!exchange(client,server,914)) return 0;
    phase=5;
    if(!exchange(server,client,4092)) return 0;
    msData=GetTickCount()-begin-msHello;
    phase=6;
    br_ssl_engine_close(client);
    while(!(br_ssl_engine_current_state(client)&br_ssl_engine_current_state(server)&BR_SSL_CLOSED))
        if(!step()) return 0;
    if(br_ssl_engine_last_error(client) || br_ssl_engine_last_error(server)) return 0;
    phase=7;
    return 1;
}
int entry(void) {
    U n=GetModuleFileNameW(0,path,COUNT(path));
    if(!n || n>=COUNT(path)) { show(L"无法核对路径，未测试。"); return 0; }
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) { show(L"请从原 U 盘的 CEProbe 目录运行。"); return 0; }
    if(MessageBoxW(0,L"停车后运行本地 TLS 1.2 测试？\r\n保持供电，全程保留 U 盘，不接手机。\r\n只用内置测试身份，不联网，不安装证书。\r\n选是开始，运算时请等待，选否退出。",CAP,0x40104)!=6) return 0;
    core=GetModuleHandleW(L"coredll.dll");
    flush=proc(core,L"FlushFileBuffers");
    if(!flush) { show(L"缺少写盘接口，未测试。请拍照。"); return 0; }
    begin=GetTickCount();
    U ok=exercise();
    U elapsed=GetTickCount()-begin;
    put(0xfeff); add(L"CEProbe 4.3 / offline BearSSL TLS 1.2\r\n");
    field(L"phase",phase); field(L" providerErr",providerErr);
    field(L" clientErr",phase>=3?br_ssl_engine_last_error(client):0);
    field(L" serverErr",phase>=3?br_ssl_engine_last_error(server):0);
    field(L" cleanup",cleanup); nl();
    field(L"tls12",phase>=4); field(L" c2s",phase>=5?914:0);
    field(L" s2c",phase>=6?4092:0); field(L" closed",ok); nl();
    field(L"wireC",wire[0]); field(L" wireS",wire[1]); field(L" turns",turns); nl();
    field(L"helloMs",msHello); field(L" dataMs",msData); field(L" elapsedMs",elapsed);
    add(L"\r\n[END]\r\n");
    wipe((B*)&state,sizeof(state));
    if(!save()) { show(L"报告写入或核对失败，请拍照。点确定退出。"); return 0; }
    used=0;
    if(cleanup) add(L"资源释放异常，请拍照。");
    else if(ok) add(L"本地 TLS 1.2 双向收发通过。");
    else add(L"本地测试未通过，带回报告即可。");
    add(L"\r\n已保存并核对 "); add(fileName+COUNT(USB)-1);
    add(L"\r\n点确定退出，无需重测。"); put(0); show(report);
    return 0;
}
