// Strictly local lab. No transport, credentials, signing functions or external input.
// V1LAB59 checks a fixed public KAT and audit rules over synthetic metadata only.
#if !defined(V1LAB59) || defined(LIVE12) || defined(MFI55) || defined(PAIR46) || defined(USB_CHILD)
#error "V1LAB59 is a stand-alone verifier"
#endif
#include "bearssl.h"
typedef unsigned int U;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4,"WinCE ARM ABI");
#include "usb.h"
#define CAP L"CEProbe 5.9 LAB  /  离线自检"
#define REPORT_PATTERN L"LB00.TXT"
#include "local_report.h"
#include "freestanding43.h"
#include "fixture59.h"

static struct {
    B digest[32],signature[64],checksum[32];
    br_sha256_context sha;
    B previous[37];
    U offset,previousSize;
} scratch;
static U cleared(void) {
    wipe((B*)&scratch,sizeof(scratch));
    volatile const B *p=(const B*)&scratch;
    for(U i=0;i<sizeof(scratch);i++) if(p[i]) return 0;
    return 1;
}

// Only the compiled fixture is hashed. Check that a second copy of a
// block is ignored. Reject holes and changed copies without moving the cursor.
static U sample_block(U offset,const B *block,U length) {
    if(!length || length>sizeof(scratch.previous) || offset>sizeof(exampleCert)-length) return 0;
    if(offset!=scratch.offset) {
        if(offset+length==scratch.offset && length==scratch.previousSize &&
           equal(block,scratch.previous,length)) return 2;
        return 0;
    }
    memcpy(scratch.previous,block,length);
    scratch.previousSize=length;
    br_sha256_update(&scratch.sha,block,length);
    scratch.offset+=length;
    return 1;
}
static U sample_integrity(void) {
    br_sha256_init(&scratch.sha);
    if(sample_block(1,exampleCert,1)) return 0;
    while(scratch.offset<sizeof(exampleCert)) {
        U off=scratch.offset;
        U n=sizeof(exampleCert)-off;
        if(n>37) n=37;
        B changed[37];
        memcpy(changed,exampleCert+off,n);
        changed[n-1]^=1;
        if(sample_block(off,exampleCert+off,n)!=1 ||
           sample_block(off,exampleCert+off,n)!=2 ||
           sample_block(off,changed,n)!=0 || scratch.offset!=off+n) return 0;
        wipe(changed,sizeof(changed));
    }
    br_sha256_out(&scratch.sha,scratch.checksum);
    return equal(scratch.checksum,exampleChecksum,sizeof(exampleChecksum));
}
// Verify two fixed answers. The ARM binary has no signing code or secret key.
static U verify_sample(unsigned damage) {
    br_ec_public_key pk={BR_EC_secp256r1,(B*)examplePoint,sizeof(examplePoint)};
    memcpy(scratch.digest,exampleDigest,sizeof(scratch.digest));
    memcpy(scratch.signature,exampleSignature,sizeof(scratch.signature));
    if(damage) scratch.signature[0]^=1;
    return br_ecdsa_i15_vrfy_raw(&br_ec_p256_m15, scratch.digest,
        sizeof(scratch.digest), &pk, scratch.signature, sizeof(scratch.signature));
}
_Static_assert(sizeof(exampleSignature)==64 && sizeof(examplePoint)==65 &&
               sizeof(exampleDigest)==32 && sizeof(exampleChecksum)==32,"public lab fixture");

// Length-only synthetic observations. These are NOT device messages.
// Decision 1/2 = simulated accept/reject, 0 = absent.
// Fault 1/2/3 = injected local failure, interrupted read, cancelled run.
typedef struct {
    U cert,challenge,signature,turns,decision,observation,fault,expected;
} Sample;
#define FULL sizeof(exampleCert)
static const Sample tests[]={
    {FULL,32,64,2,1,1,0,1},  // simulated accept, then identification
    {FULL,32,64,2,2,0,0,2},  // simulated rejection
    {FULL,32,64,2,0,0,0,4},  // no verdict
    {0,0,0,0,0,0,0,8},      // missing sample
    {FULL-1,0,0,0,0,0,0,5},
    {FULL,31,0,1,0,0,0,5},
    {FULL,32,0,1,0,0,1,9},
    {FULL,0,0,1,0,0,2,6},
    {FULL,0,0,1,0,0,3,7},
    {FULL,32,64,2,1,2,0,1},  // other observation
    {FULL,32,64,2,1,0,0,1},  // no further observation
    {FULL,0,0,1,1,0,0,5},    // premature success must be rejected
    {FULL,32,63,1,0,0,0,5},
    {FULL,32,64,2,2,1,0,5}   // contradictory follow-up
};
static U review(const Sample *s) {
    if(!s->cert) return 8;
    if(s->cert!=FULL) return 5;
    if(s->fault==3) return 7;
    if(s->fault==2) return 6;
    if(s->challenge!=32) return 5;
    if(s->fault==1) return 9;
    if(s->signature!=64 || s->turns!=2 || (s->observation && s->decision!=1)) return 5;
    if(!s->decision) return 4;
    return s->decision==1?1:2;
}

static U samples(void) {
    U pass=1;
    for(U i=0;i<COUNT(tests);i++) {
        U tick=GetTickCount();
        const Sample *s=&tests[i];
        U result=review(s);
        field(L"case",i+1);field(L" authResult",result);
        field(L" cert",s->cert);field(L" challenge",s->challenge);
        field(L" signature",s->signature);field(L" turns",s->turns);
        field(L" authIo",s->fault==2);field(L" authErr",result>=5?result:0);
        field(L" authMs",GetTickCount()-tick);
        field(L" follow",result==1?s->observation:0);nl();
        pass&=(result==s->expected);
    }
    return pass;
}
int entry(void) {
    (void)load; (void)unload;
    U n=GetModuleFileNameW(0,path,COUNT(path));
    if(!n || n>=COUNT(path)) { show(L"无法核对路径，未开始。"); return 0; }
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) { show(L"仅在原测试盘 CEProbe 目录运行。"); return 0; }
    if(MessageBoxW(0,L"运行本机离线自检？\r\n停车后操作，不接手机，不拔 U 盘。\r\n只用内置样本和模拟事件，无法验证手机认证。\r\n选是开始并自动保存报告，选否退出。",CAP,0x40104)!=6) return 0;
    core=GetModuleHandleW(L"coredll.dll");
    flush=proc(core,L"FlushFileBuffers");
    if(!flush) { show(L"缺少写盘接口，未测试。"); return 0; }
    U start=GetTickCount();
    U dataOK=sample_integrity();
    U positive=verify_sample(0);
    U negative=!verify_sample(1);
    cleanup=!cleared();
    put(0xfeff);
    add(L"CEProbe 5.9 LAB / synthetic offline self-test\r\n");
    add(L"labOnly=1 phone=0 liveAuth=0 transport=0\r\n");
    field(L"sampleOK",dataOK);field(L" verifyOK",positive);
    field(L" rejectBad",negative);field(L" verifyMs",GetTickCount()-start);nl();
    U pass=samples() && dataOK && positive && negative && !cleanup;
    field(L"cleanup",cleanup);field(L" elapsedMs",GetTickCount()-start);
    field(L" cases",COUNT(tests));field(L" checksPass",pass);
    add(L"\r\n[END]\r\n");
    if(!save()) { show(L"报告写入或回读失败，请拍照。"); return 0; }
    used=0;
    add(pass?L"离线自检通过，未连接手机。":L"离线自检异常，请带回报告。");
    add(L"\r\n已保存并核对 ");add(fileName+COUNT(USB)-1);
    add(L"\r\n仅模拟，不代表配件认证通过。");put(0);
    show(report);
    return 0;
}
