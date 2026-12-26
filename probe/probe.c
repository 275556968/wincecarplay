// WinCE ARM, Unicode. No CRT or SDK headers required.
typedef unsigned int U;
typedef unsigned short W;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C)==2 && sizeof(void*)==4, "requires 32-bit target and UTF-16");
extern int MessageBoxW(void*,const C*,const C*,U);
#if defined(SCAN) || defined(UI)
#include "usb.h"
#endif
#ifdef NET
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.9  |  Network",0x40000)
#define LIMIT 16384
#elif defined(FRAME)
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.8  |  Frames",0x40000)
#define LIMIT 8192
#elif defined(VIDEO)
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.7  |  Video",0x40000)
#define LIMIT 32768
#elif defined(AUDIO)
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.4  |  Audio",0x40000)
#define LIMIT 4096
#elif defined(UI)
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.3  |  A4L",0x40000)
#define LIMIT 4096
#elif defined(SCAN)
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.2  |  Scan",0x40000)
#define LIMIT 65536
#else
#define SHOW(msg) MessageBoxW(0,msg,L"CEProbe 0.1  |  ARM",0x40000)
#define LIMIT 1024
#endif
#ifdef HELLO
int entry(void) {
    SHOW(L"HELLO OK\nARM EXE started.\nOK = exit");
    return 0;
}
#else
typedef struct { U size,major,minor,build,platform; C csd[128]; } Version;
typedef struct {
    W arch,reserved;
    U page,low,high,mask,cores,type,granularity;
    W level,revision;
} Sys;
typedef struct { U size,load,ram,freeRam,page,freePage,virt,freeVirt; } Mem;
_Static_assert(sizeof(Version)==276 && sizeof(Sys)==36 && sizeof(Mem)==32,"CE ABI");
extern U GetModuleFileNameW(void*,C*,U);
extern U GetVersionExW(Version*);
extern void GetSystemInfo(Sys*);
extern void GlobalMemoryStatus(Mem*);
extern int GetSystemMetrics(int);
extern U CreateFileW(const C*,U,U,void*,U,U,void*);
extern U WriteFile(U,const void*,U,U*,void*);
extern U CloseHandle(U);
extern U GetLastError(void);
static C report[LIMIT];
static C path[260];
#ifndef PLAYER
static Version ver;
static Sys sys;
static Mem mem;
#endif
static U len;
static void put(C c) { if (len<LIMIT-1) report[len++]=c; }
static void add(const C *s) { while (*s) put(*s++); }
static void number(U n) {
    // Avoid a runtime dependency on division helpers.
    U d[]={1000000000,100000000,10000000,1000000,100000,10000,1000,100,10,1};
    int started=0;
    for (U i=0;i<10;i++) {
        C c='0';
        while(n>=d[i]) { n-=d[i]; c++; }
        if(c!='0'||started||i==9) { put(c); started=1; }
    }
}
static void field(const C* name,U value) { add(name); number(value); }
#ifndef PLAYER
#ifdef SCAN
#include "scan.h"
#endif
static void summary(void) {
    if(ver.size) {
        field(L"OS ",ver.major); field(L".",ver.minor); field(L" build ",ver.build);
    } else add(L"OS unknown");
    field(L"\r\nDisplay ",GetSystemMetrics(0)); field(L" x ",GetSystemMetrics(1));
    field(L"\r\nRAM MiB free/total ",mem.freeRam>>20); field(L"/",mem.ram>>20);
}
#endif
static const C *stage;
#ifdef VIDEO
static U output=0; // initialized on entry
static U written,io_error;
static U (*flush)(U);
static void write_report(void) {
    if(io_error || written>=len) return;
    U bytes=2*(len-written),count=0;
    if(!WriteFile(output,report+written,bytes,&count,0) || count!=bytes) {
        io_error=29; return;
    }
    written=len;
    if(flush) flush(output);
}
#ifndef PLAYER
static void checkpoint(void) { write_report(); }
#endif
#endif
static U save(U pos) {
    // Limit writes to the CEProbe folder alongside this executable.
    const C *dir=L"\\CEPROBE\\";
    stage=L"Path";
    if(pos<=9 || pos+10>260 || path[0]!='\\') return 123;
    for(U i=0;i<9;i++) {
        C c=path[pos-9+i];
        if(c>='a'&&c<='z') c-=32;
        if(c!=dir[i]) return 123;
    }
#ifdef UI
    if(!usb_path(path,pos)) return 123;
#ifdef PLAYER
    const C *name=L"VP00.TXT";
#elif defined(NET)
    const C *name=L"NT00.TXT";
#elif defined(FRAME)
    const C *name=L"FR00.TXT";
#elif defined(VIDEO)
    const C *name=L"VD00.TXT";
#elif defined(AUDIO)
    const C *name=L"AU00.TXT";
#else
    const C *name=L"UI00.TXT";
#endif
#elif defined(SCAN)
    if(!usb_path(path,pos)) return 123;
    const C *name=L"HW00.TXT";
#else
    const C *name=L"CE00.TXT";
#endif
    for(U i=0;i<=8;i++) path[pos+i]=name[i];
    stage=L"Create";
    for(U a=0;a<10;a++) for(U b=(a?0:1);b<10;b++) {
        path[pos+2]='0'+a; path[pos+3]='0'+b;
        U h=CreateFileW(path,0x40000000,0,0,1,0x80,0); // CREATE_NEW
        if(h==0xffffffff) {
            U err=GetLastError();
            if(err==80 || err==183) continue;
            return err?err:1;
        }
#ifdef VIDEO
        output=h;
        return 0;
#else
        U count=0,err=0;
        stage=L"Write";
        if(!WriteFile(h,report,len*2,&count,0)) { err=GetLastError(); if(!err) err=29; }
        else if(count!=len*2) err=29;
        if(!CloseHandle(h) && !err) { stage=L"Close"; err=GetLastError(); if(!err) err=1; }
        return err;
#endif
    }
    return 80;
}
#ifdef PLAYER
#include "player.h"
#else
#ifdef UI
#include "ui.h"
#endif
int entry(void) {
    U n=GetModuleFileNameW(0,path,260);
    if(n>=260) n=0;
    path[n]=0;
    ver.size=sizeof(ver);
    if(!GetVersionExW(&ver)) ver.size=0;
    GetSystemInfo(&sys);
    mem.size=sizeof(mem); GlobalMemoryStatus(&mem);
    put(0xfeff);
#ifdef NET
    add(L"CEProbe 0.9 ARM\r\n");
#elif defined(FRAME)
    add(L"CEProbe 0.8 ARM\r\n");
#elif defined(VIDEO)
    add(L"CEProbe 0.7 ARM\r\n");
#elif defined(AUDIO)
    add(L"CEProbe 0.4 ARM\r\n");
#elif defined(UI)
    add(L"CEProbe 0.3 ARM\r\n");
#elif defined(SCAN)
    add(L"CEProbe 0.2 ARM\r\n");
#else
    add(L"CEProbe 0.1 ARM\r\n");
#endif
    summary();
    if(ver.size) field(L"\r\nPlatform ID: ",ver.platform);
    field(L"\r\nCPU architecture: ",sys.arch);
    field(L"\r\nProcessor type: ",sys.type);
    field(L"\r\nLevel: ",sys.level); field(L" revision: ",sys.revision);
    field(L"\r\nProcessor count: ",sys.cores);
    field(L"\r\nPage bytes: ",sys.page);
    field(L"\r\nPhysical bytes: ",mem.ram);
    field(L"\r\nAvailable physical bytes: ",mem.freeRam);
    field(L"\r\nAvailable virtual bytes: ",mem.freeVirt);
    add(L"\r\nEXE: "); add(path); add(L"\r\n");
    while(n && path[n-1]!='\\') n--;
#ifdef VIDEO
    U err=save(n);
    if(!err) {
        stage=L"Write";
        U core=GetModuleHandleW(L"coredll.dll");
        if(core) flush=GetProcAddressW(core,L"FlushFileBuffers");
        checkpoint();
        if(!io_error) run_ui();
        checkpoint();
        err=io_error;
        if(!CloseHandle(output) && !err) { stage=L"Close"; err=1; }
    }
#else
#ifdef UI
    if(usb_path(path,n)) run_ui();
#elif defined(SCAN)
    if(usb_path(path,n)) scan();
    U clipped=len>=LIMIT-1;
    if(clipped) { len=LIMIT-32; add(L"\r\n[TRUNCATED]\r\n"); }
#endif
    U err=save(n);
#endif
    len=0;
    summary();
    if(err) { add(L"\r\n"); add(stage); field(L" error ",err); }
    else { add(L"\r\nSaved: "); add(path+n); }
#ifdef SCAN
    if(!err && clipped) add(L" (partial)");
#endif
#if defined(AUDIO) || defined(VIDEO)
    if(problem) { add(L"\r\n"); add(problem); }
#endif
    report[len]=0;
#ifdef UI
    if(timedout) return 0;
#endif
    SHOW(report);
    return 0;
}
#endif

#endif
