// WinCE ARM: inspect the first local Schannel output only. No transport.
typedef unsigned int U;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#include "usb.h"
#define CAP L"CEProbe 4.2  /  离线 TLS 自检"
#define REPORT_PATTERN L"TL00.TXT"
#include "local_report.h"
#include "hello42.h"

typedef struct { U lower,upper; } Handle;
typedef struct { U size,type; B *data; } Buffer;
typedef struct { U version,count; Buffer *buffers; } Desc;
typedef struct {
    U version,count,certs,store,mappers,mapperList,algCount,algList,
      protocols,minBits,maxBits,lifetime,flags,format;
} Credentials;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4 && sizeof(Handle)==8 &&
    sizeof(Buffer)==12 && sizeof(Desc)==12 && sizeof(Credentials)==56,"CE SSPI ABI");
#define CONTINUE_NEEDED 0x00090312u
static U (*acquire)(const C*,const C*,U,void*,Credentials*,void*,void*,Handle*,Handle*);
static U (*init)(Handle*,Handle*,const C*,U,U,U,Desc*,U,Handle*,Desc*,U*,Handle*);
static U (*release)(Handle*),(*drop)(Handle*),(*freeToken)(void*);
static U trial(U protocols,U enabled) {
    U start=GetTickCount(),arc=BAD,irc=BAD,attributes=0;
    Handle cred={BAD,BAD},context={BAD,BAD},expiry={0,0};
    Credentials cfg;
    wipe((B*)&cfg,sizeof(cfg));
    cfg.version=4; cfg.protocols=protocols; cfg.flags=0x10; // SCH_CRED_NO_DEFAULT_CREDS
    Buffer token={0,2,0}; // SECBUFFER_TOKEN, allocated by the provider
    Desc out={0,1,&token};
    Offer details;
    wipe((B*)&details,sizeof(details));
    if(enabled) {
        arc=acquire(0,L"Microsoft Unified Security Protocol Provider",2,0,&cfg,0,0,&cred,&expiry);
        if(!arc) {
            // Stream, allocate memory, only supplied credentials, confidentiality,
            // replay and sequence detection. No manual-validation flag.
            irc=init(&cred,0,L"offline.invalid",0x819c,0,0x10,0,0,&context,&out,&attributes,&expiry);
            if(irc==CONTINUE_NEEDED && out.version==0 && out.count==1 &&
               out.buffers==&token && token.type==2 && token.data &&
               !hello42(token.data,token.size,&details))
                wipe((B*)&details,sizeof(details));
            if(token.data) {
                if(token.size<=32768) wipe(token.data,token.size);
                if(freeToken(token.data)) cleanup|=1;
            }
            if(!(irc&0x80000000u) && drop(&context)) cleanup|=2;
            if(release(&cred)) cleanup|=4;
        }
    }
    field(L"requested",protocols); field(L" enabled",enabled); field(L" acquire",arc);
    field(L" init",irc); field(L" bytes",token.size);
    field(L" wire",details.wire); field(L" legacy",details.legacy);
    field(L" versions",details.versions); field(L" suites",details.suites);
    field(L" ecdheRsaGcm",details.gcm12); field(L" suite13",details.suite13);
    field(L" ms",GetTickCount()-start); nl();
    return modern42(&details);
}
static U probe(void) {
    U lib=load && unload?load(L"\\Windows\\secur32.dll"):0;
    U err=!lib && load && unload?GetLastError():0;
    acquire=proc(lib,L"AcquireCredentialsHandleW");
    init=proc(lib,L"InitializeSecurityContextW");
    release=proc(lib,L"FreeCredentialsHandle");
    drop=proc(lib,L"DeleteSecurityContext");
    freeToken=proc(lib,L"FreeContextBuffer");
    U api=acquire && init && release && drop && freeToken;
    field(L"secur32",!!lib); field(L" loadErr",err); field(L" api",api); nl();
    U first=trial(0,api);
    U second=trial(0x800,api && !cleanup); // SP_PROT_TLS1_2_CLIENT, verify actual output too
    if(lib && !unload(lib)) cleanup|=8;
    return (first || second) && !cleanup;
}
int entry(void) {
    U n=GetModuleFileNameW(0,path,COUNT(path));
    if(!n || n>=COUNT(path)) { show(L"无法核对路径，未测试。"); return 0; }
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) { show(L"请从原 U 盘的 CEProbe 目录运行。"); return 0; }
    if(MessageBoxW(0,L"停车后运行一次离线 TLS 自检？\r\n全程保留 U 盘，不接手机。\r\n只在内存检查握手首包，不联网，不配对。\r\n选是开始并自动保存，选否退出。",CAP,0x40104)!=6) return 0;
    core=GetModuleHandleW(L"coredll.dll");
    flush=proc(core,L"FlushFileBuffers");
    if(!flush) { show(L"缺少写盘接口，未测试。请拍照。"); return 0; }
    load=proc(core,L"LoadLibraryW"); unload=proc(core,L"FreeLibrary");
    put(0xfeff); add(L"CEProbe 4.2 / local TLS offer only\r\n");
    U modern=probe();
    field(L"cleanup",cleanup); field(L" modernOffer",modern); add(L"\r\n[END]\r\n");
    if(!save()) { show(L"报告写入或核对失败，请拍照。点确定退出。"); return 0; }
    used=0;
    if(cleanup) add(L"释放资源时有异常，请拍照。");
    else if(modern) add(L"首包提出 TLS 1.2 或更高版本。");
    else add(L"未确认 TLS 1.2 或更高版本。");
    add(L"\r\n已保存并核对 "); add(fileName+COUNT(USB)-1);
    add(L"\r\n点确定退出，无需重测。"); put(0);
    show(report);
    return 0;
}
