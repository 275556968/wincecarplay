// CEProbe 4.1. Standalone offline checks, no USB driver or phone session.
typedef unsigned int U;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
typedef struct { U size; B *data; } Blob;
_Static_assert(sizeof(C)==2 && sizeof(Blob)==8 && sizeof(void*)==4,"WinCE ARM ABI");
#include "usb.h"
#include "fixture41.h"
#define CAP L"CEProbe 4.1  /  离线加密自检"
#define REPORT_PATTERN L"CR00.TXT"
#include "local_report.h"
static U (*createHash)(U,U,U,U,U*), (*hashData)(U,const B*,U,U), (*destroyHash)(U);
static U (*getHash)(U,U,B*,U*,U), (*importKey)(U,const B*,U,U,U,U*), (*destroyKey)(U);
static U (*verify)(U,const B*,U,U,const C*,U);
static U sampleHash(U provider,U *error) {
    U h=0;
    if(!createHash(provider,0x800c,0,0,&h)) { *error=GetLastError(); return 0; }
    if(!hashData(h,(const B*)"abc",3,0)) {
        *error=GetLastError();
        if(!destroyHash(h)) cleanup|=1;
        return 0;
    }
    return h;
}
static U shaTest(U provider,U *error) {
    U h=sampleHash(provider,error);
    if(!h) return 0;
    B digest[32]; U n=sizeof(digest);
    U ok=getHash(h,2,digest,&n,0); // HP_HASHVAL
    if(!ok) *error=GetLastError();
    if(!destroyHash(h)) cleanup|=1;
    return ok && n==sizeof(digest) && equal(digest,digest41,n);
}
static U rsaTest(U provider,U *error) {
    U key=0,score=0;
    if(!importKey(provider,public41,sizeof(public41),0,0,&key)) {
        *error=GetLastError(); return 0;
    }
    B sig[256];
    _Static_assert(sizeof(signature41)==sizeof(sig),"RSA-2048");
    for(U j=0;j<sizeof(sig);j++) sig[j]=signature41[j];
    // A fresh hash is required after each verification. Only BAD_SIGNATURE
    // counts as the expected rejection, not an arbitrary API failure.
    for(U i=0;i<2;i++) {
        U h=sampleHash(provider,error);
        if(!h) break;
        if(i) sig[0]^=1;
        U pass=verify(h,sig,sizeof(sig),key,0,0);
        U err=pass?0:GetLastError();
        if(!destroyHash(h)) cleanup|=1;
        if(!i && pass) score|=1;
        else if(i && !pass && err==0x80090006u) score|=2;
        else { *error=err; break; }
    }
    if(!destroyKey(key)) cleanup|=2;
    return score;
}
static U randomTest(U provider,U (*random)(U,U,B*),U *error) {
    B sample[64];
    wipe(sample,sizeof(sample));
    U ok=random(provider,32,sample) && random(provider,32,sample+32);
    if(!ok) *error=GetLastError();
    U varyA=0,varyB=0;
    for(U i=1;i<32;i++) {
        varyA|=sample[i]^sample[0];
        varyB|=sample[32+i]^sample[32];
    }
    ok=ok && varyA && varyB && !equal(sample,sample+32,32);
    wipe(sample,sizeof(sample));
    return ok;
}
static U providers(void) {
    U (*acquire)(U*,const C*,const C*,U,U)=proc(core,L"CryptAcquireContextW");
    U (*release)(U,U)=proc(core,L"CryptReleaseContext");
    U (*random)(U,U,B*)=proc(core,L"CryptGenRandom");
    createHash=proc(core,L"CryptCreateHash"); hashData=proc(core,L"CryptHashData");
    getHash=proc(core,L"CryptGetHashParam"); destroyHash=proc(core,L"CryptDestroyHash");
    importKey=proc(core,L"CryptImportKey"); destroyKey=proc(core,L"CryptDestroyKey");
    verify=proc(core,L"CryptVerifySignatureW");
    U ctx=acquire && release, hash=createHash && hashData && getHash && destroyHash;
    U rsa=hash && importKey && destroyKey && verify;
    field(L"contextApi",ctx); field(L" randomApi",!!random);
    field(L" hashApi",hash); field(L" rsaApi",rsa); nl();
    U any=0;
    for(U i=0;i<2;i++) {
        U type=i?1:24,provider=0,re=0,he=0,se=0;
        // CRYPT_VERIFYCONTEXT: no named or persisted key container.
        U opened=ctx && acquire(&provider,0,0,type,0xf0000000u);
        U error=ctx && !opened?GetLastError():0;
        U rng=opened && random && randomTest(provider,random,&re);
        U sha=opened && hash && shaTest(provider,&he);
        U score=sha && rsa?rsaTest(provider,&se):0;
        if(opened && !release(provider,0)) cleanup|=4;
        field(L"provider",type); field(L" open",opened); field(L" openErr",error);
        field(L" random",rng); field(L" randomErr",re);
        field(L" sha256",sha); field(L" hashErr",he);
        field(L" rsaValid",score&1); field(L" rsaReject",score>>1); field(L" rsaErr",se); nl();
        if(rng && sha && score==3) any=1;
    }
    return any;
}
// Same-process DPAPI round trip on a public, non-secret marker only.
static U protection(void) {
    U (*protect)(Blob*,const C*,Blob*,void*,void*,U,Blob*)=proc(core,L"CryptProtectData");
    U (*unprotect)(Blob*,C**,Blob*,void*,void*,U,Blob*)=proc(core,L"CryptUnprotectData");
    void *(*freeBlock)(void*)=proc(core,L"LocalFree");
    static const B sample[]="CEProbe 4.1 offline sample";
    B marker[sizeof(sample)-1];
    for(U i=0;i<sizeof(marker);i++) marker[i]=sample[i];
    Blob plain={sizeof(marker),marker},sealed={0,0},out={0,0};
    U api=protect && unprotect && freeBlock;
    U encrypted=api && protect(&plain,L"",0,0,0,1,&sealed); // no UI
    U err=api && !encrypted?GetLastError():0;
    U changed=encrypted && sealed.data && sealed.size && sealed.size<=65536 &&
              (sealed.size!=plain.size || !equal(sealed.data,plain.data,plain.size));
    U decrypted=changed && unprotect(&sealed,0,0,0,0,1,&out);
    if(changed && !decrypted) err=GetLastError();
    U match=decrypted && out.data && out.size==plain.size && equal(out.data,plain.data,plain.size);
    if(decrypted && out.data && freeBlock(out.data)) cleanup|=8;
    if(encrypted && sealed.data && freeBlock(sealed.data)) cleanup|=16;
    field(L"dpapi",api); field(L" protect",encrypted); field(L" changed",changed);
    field(L" unprotect",decrypted); field(L" match",match); field(L" dpErr",err); nl();
    return match;
}
static U systemLibrary(const C *path) {
    return load && unload?load(path):0;
}
static U certificate(void) {
    U lib=systemLibrary(L"\\Windows\\crypt32.dll");
    U error=!lib && load && unload?GetLastError():0;
    U (*parse)(U,const B*,U)=proc(lib,L"CertCreateCertificateContext");
    U (*release)(U)=proc(lib,L"CertFreeCertificateContext");
    U api=parse && release, context=api?parse(1,cert41,sizeof(cert41)):0;
    if(api && !context) error=GetLastError();
    if(context && !release(context)) cleanup|=32;
    if(lib && !unload(lib)) cleanup|=64;
    field(L"crypt32",!!lib); field(L" certApi",api); field(L" parsed",!!context);
    field(L" certErr",error); nl();
    return !!context;
}
// Package discovery only. No credentials, security context or network connection.
static U security(void) {
    U lib=systemLibrary(L"\\Windows\\secur32.dll");
    U error=!lib && load && unload?GetLastError():0;
    U (*query)(const C*,void**)=proc(lib,L"QuerySecurityPackageInfoW");
    U (*release)(void*)=proc(lib,L"FreeContextBuffer");
    U api=query && release, rc=BAD, found=0;
    U direct=proc(lib,L"AcquireCredentialsHandleW") && proc(lib,L"FreeCredentialsHandle") &&
             proc(lib,L"InitializeSecurityContextW") && proc(lib,L"DeleteSecurityContext") &&
             proc(lib,L"EncryptMessage") && proc(lib,L"DecryptMessage");
    U table=!!proc(lib,L"InitSecurityInterfaceW");
    if(api) {
        void *info=0;
        rc=query(L"Microsoft Unified Security Protocol Provider",&info);
        if(!rc && info) {
            found=1;
            if(release(info)) cleanup|=128;
        }
    }
    if(lib && !unload(lib)) cleanup|=256;
    field(L"secur32",!!lib); field(L" loadErr",error); field(L" table",table);
    field(L" direct",direct); field(L" packageApi",api); field(L" package",found);
    field(L" status",rc); nl();
    return found;
}
int entry(void) {
    U n=GetModuleFileNameW(0,path,COUNT(path));
    if(!n || n>=COUNT(path)) { show(L"无法核对路径，未测试。"); return 0; }
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) { show(L"请从原 U 盘的 CEProbe 目录运行。"); return 0; }
    if(MessageBoxW(0,L"停车后运行一次离线自检？\r\n全程保留 U 盘，不接手机。\r\n只用测试样本，不安装证书，不配对。\r\n选是开始并自动保存，选否退出。",CAP,0x40104)!=6) return 0;
    core=GetModuleHandleW(L"coredll.dll");
    flush=proc(core,L"FlushFileBuffers");
    if(!flush) { show(L"缺少写盘接口，未测试。请拍照。"); return 0; }
    load=proc(core,L"LoadLibraryW"); unload=proc(core,L"FreeLibrary");
    U start=GetTickCount();
    put(0xfeff); add(L"CEProbe 4.1 / offline crypto self-test\r\n");
    U crypto=providers();
    U protect=protection();
    U cert=certificate();
    U package=security();
    U all=crypto && protect && cert && package && !cleanup;
    field(L"cleanup",cleanup); field(L" elapsedMs",GetTickCount()-start);
    field(L" checksPass",all); add(L"\r\n[END]\r\n");
    if(!save()) { show(L"报告写入或核对失败，请拍照。点确定退出。"); return 0; }
    used=0;
    if(cleanup) add(L"释放资源时有异常，请拍照。");
    else if(all) add(L"本地检查通过，尚未测试手机连接。");
    else add(L"部分项目未通过，带回报告即可。");
    add(L"\r\n已保存并核对 "); add(fileName+COUNT(USB)-1);
    add(L"\r\n点确定退出，无需重测。"); put(0);
    show(report);
    return 0;
}
