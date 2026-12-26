// Standalone CE user-mode test. Only feeds synthetic USBD calls and captured inputs.
#include "abi.h"
#include "captured.h"
#define ROOT L"\\USB Disk\\CEiPhone\\"
#define FAIL 0xffffffffu
#define CAP L"CEProbe 1.1  /  iPhone USB"
extern U GetModuleFileNameW(U,C*,U),GetModuleHandleW(const C*),GetLastError(void);
extern U MessageBoxW(U,const C*,const C*,U);
extern void *GetProcAddressW(U,const C*);
extern U CreateFileW(const C*,U,U,void*,U,U,void*);
extern U WriteFile(U,const void*,U,U*,void*);
static U (*load)(const C*);
static U (*unload)(U);
static U (*flush)(U);
static C logbuf[8192],filename[64];
static U n,written,out,error;
static void put(C c) { if(n<8191) logbuf[n++]=c; }
static void add(const C *s) { while(*s) put(*s++); }
static void hex(const C *label,U v) {
    add(label);
    for(int i=28;i>=0;i-=4) put(L"0123456789ABCDEF"[(v>>i)&15]);
}
static void save(void) {
    if(error || n<=written) return;
    U count=0,bytes=2*(n-written);
    if(!WriteFile(out,logbuf+written,bytes,&count,0) || count!=bytes) { error=1; return; }
    written=n;
    if(flush && !flush(out)) error=1;
}
static void line(const C *s) { add(s); add(L"\r\n"); save(); }
static int exact(const C *a,const C *b) {
    while(*a || *b) {
        C x=*a++, y=*b++;
        if(x>='a' && x<='z') x-=32;
        if(y>='a' && y<='z') y-=32;
        if(x!=y) return 0;
    }
    return 1;
}
static int file(void) {
    const C *tmpl=ROOT L"IP00.TXT";
    U i=0;
    while(tmpl[i]) { filename[i]=tmpl[i]; i++; }
    for(U a=0;a<10;a++) for(U b=a?0:1;b<10;b++) {
        filename[i-6]='0'+a; filename[i-5]='0'+b;
        out=CreateFileW(filename,0x40000000,0,0,1,0x80,0);
        if(out!=FAIL) return 1;
        U rc=GetLastError();
        if(rc!=80 && rc!=183) return 0;
    }
    return 0;
}
static Device device;
static Config active;
static Interface interfaces[8];
static Endpoint eps[8][4];
static const Device *info(U h) { return h==1234?&device:0; }
static const Interface *lookup(const Device *d,B num,B alt) {
    if(d!=&device) return 0;
    for(U i=0;i<active.count;i++) {
        const Interface *v=interfaces+i;
        if(v->desc[2]==num && v->desc[3]==alt) return v;
    }
    return 0;
}
// Make CE-style 32-bit descriptor wrappers from the immutable configuration 4 sample.
static int fixture(void) {
    device.bytes=sizeof(device); device.desc[0]=18; device.desc[1]=1;
    device.desc[8]=0xac; device.desc[9]=5; device.desc[10]=0xa8; device.desc[11]=0x12;
    device.desc[17]=4; device.active=&active;
    active.bytes=sizeof(active); active.interfaces=interfaces;
    for(U i=0;i<9;i++) active.desc[i]=config4[i];
    U offset=9,ep=0;
    while(offset<sizeof(config4)) {
        const B *d=config4+offset;
        if(offset+2>sizeof(config4) || d[0]<2 || offset+d[0]>sizeof(config4)) return 0;
        if(d[1]==4) {
            if(active.count>=8 || d[0]!=9 || d[4]>4) return 0;
            Interface *v=interfaces+active.count;
            v->bytes=sizeof(*v); v->endpoints=eps[active.count]; active.count++; ep=0;
            for(U i=0;i<9;i++) v->desc[i]=d[i];
        } else if(d[1]==5) {
            if(!active.count || d[0]<7 || ep>=4) return 0;
            Endpoint *e=&eps[active.count-1][ep++];
            e->bytes=sizeof(*e);
            for(U i=0;i<7;i++) e->desc[i]=d[i];
        }
        offset+=d[0];
    }
    return 1;
}
static void record(const Result *r) {
    hex(L"status=",r->status); hex(L" cfg=",r->config);
    hex(L" interface=",r->number); hex(L" altMask=",r->alt_mask);
    hex(L" preferred=",r->alternate); hex(L" IN=",r->in_addr); hex(L" OUT=",r->out_addr);
    hex(L" INsize=",r->in_size); hex(L" OUTsize=",r->out_size); line(L"");
}
static int expected(const Result *r) {
    return r->status==MATCH && r->config==4 && r->number==2 && r->alternate==1 &&
           r->alt_mask==6 && r->in_addr==0x86 && r->out_addr==5 &&
           r->in_size==512 && r->out_size==512;
}
static UsbFns functions;
static int simulate(Inspect inspect,Attach attach) {
    if(!fixture()) return 0;
    functions.bytes=sizeof(functions); functions.info=info; functions.lookup=lookup;
    const Interface *net=lookup(&device,2,0);
    Result result;
    // Reject other functions, a truncated host table and an interface with only alt 0.
    for(U i=0;i<2;i++) {
        const Interface *other=lookup(&device,i,0);
        if(!other || inspect(1234,&functions,other,&result)!=NOT_TARGET) return 0;
    }
    functions.bytes=sizeof(functions)-4;
    if(inspect(1234,&functions,net,&result)!=ABI_ERROR) return 0;
    functions.bytes=sizeof(functions);
    U saved=active.count;
    active.count=3;
    if(inspect(1234,&functions,net,&result)!=NO_DATA_ALT || result.in_addr || result.out_addr) return 0;
    active.count=saved;
    if(inspect(1234,&functions,0,&result)!=MATCH || !expected(&result) || result.config_count!=4) return 0;
    if(!net || inspect(1234,&functions,net,&result)!=MATCH || !expected(&result)) return 0;
    record(&result);
    U map=CreateFileMappingW(FAIL,0,4,0,sizeof(Channel),SESSION);
    if(!map) return 0;
    Channel *channel=MapViewOfFile(map,2,0,0,sizeof(Channel));
    int ok=0;
    if(channel) {
        if(channel->tag==0) {
            channel->tag=READY;
            U accept=1;
            U ret=attach(1234,&functions,net,L"CEProbeFixture", &accept,0,0);
            ok=ret && !accept && channel->tag==DONE && expected(&channel->result);
            hex(L"simulated accept=",accept); line(L"");
            channel->tag=0;
        } else line(L"Session busy");
        UnmapViewOfFile(channel);
    }
    CloseHandle(map);
    return ok;
}
static int replay(U module) {
    Describe describe=GetProcAddressW(module,L"IPDescribe");
    Inspect inspect=GetProcAddressW(module,L"IPInspect");
    Attach attach=GetProcAddressW(module,L"USBDeviceAttach");
    if(!describe || !inspect || !attach) { line(L"Missing driver export"); return 0; }
    line(L"[PC configuration replay, hex values]");
    for(U i=0;i<4;i++) {
        Result r;
        U status=describe(PHONE_VID,PHONE_PID,configs[i],lengths[i],&r);
        record(&r);
        if(r.config!=i+1 || (i==3 ? status!=MATCH || !expected(&r) : status!=NO_NETWORK)) return 0;
    }
    line(L"[Simulated USBDeviceAttach, no real device]");
    return simulate(inspect,attach);
}
// Merely check exports by name. No calls to install or remove a driver.
static void host(void) {
    line(L"[WinCE host API availability only]");
    U m=load(L"\\Windows\\usbd.dll");
    if(!m) { hex(L"Load usbd.dll error=",GetLastError()); line(L""); return; }
    const C *names[]={L"RegisterClientDriverID",L"RegisterClientSettings",
                       L"UnRegisterClientSettings",L"UnRegisterClientDriverID",L"GetUSBDVersion"};
    for(U i=0;i<5;i++) {
        add(names[i]); line(GetProcAddressW(m,names[i])?L" present":L" unavailable");
    }
    unload(m);
}
// Only enumerate rule names. Never read values, create keys or follow arbitrary branches.
static U (*openKey)(U,const C*,U,U,U*);
static U (*enumKey)(U,U,C*,U*,U*,C*,U*,void*);
static U (*closeKey)(U);
static U budget;
static void rules(U parent,const C *name,U depth) {
    if(!budget || error) return;
    budget--;
    for(U i=0;i<depth;i++) add(L"  ");
    add(name);
    if(depth==3) { line(L""); return; }
    U key;
    U rc=openKey(parent,name,0,0,&key);
    if(rc) { hex(L" open=",rc); line(L""); return; }
    line(L"");
    for(U index=0;budget && !error;index++) {
        C sub[96]; U len=96;
        rc=enumKey(key,index,sub,&len,0,0,0,0);
        if(rc==259) break;
        if(rc || !len || len>=96) { hex(L"  enum=",rc?rc:234); line(L""); break; }
        sub[len]=0;
        for(U i=0;i<len;i++) if(sub[i]<32 || sub[i]=='\\') sub[i]='?';
        rules(key,sub,depth+1);
    }
    closeKey(key);
}
static void matching(U core) {
    line(L"[HKLM Drivers\\USB\\LoadClients subkeys only; open=00000002 means missing]");
    openKey=GetProcAddressW(core,L"RegOpenKeyExW");
    enumKey=GetProcAddressW(core,L"RegEnumKeyExW");
    closeKey=GetProcAddressW(core,L"RegCloseKey");
    if(!openKey || !enumKey || !closeKey) { line(L"Registry API unavailable"); return; }
    U root;
    U rc=openKey(0x80000002,L"Drivers\\USB\\LoadClients",0,0,&root);
    if(rc) { hex(L"LoadClients open=",rc); line(L""); return; }
    budget=48;
    rules(root,L"1452_4776",0);
    rules(root,L"1452",0);
    rules(root,L"Default",0);
    if(!budget) line(L"[rule limit]");
    closeKey(root);
}
int entry(void) {
    C path[260];
    U size=GetModuleFileNameW(0,path,260);
    if(!size || size>=260) return 1;
    path[size]=0;
    if(!exact(path,ROOT L"IPCHECK.EXE") || !file()) {
        MessageBoxW(0,L"请检查 U 盘 CEiPhone 目录和剩余空间",CAP,0x40000); return 1;
    }
    U core=GetModuleHandleW(L"coredll.dll");
    load=GetProcAddressW(core,L"LoadLibraryW");
    unload=GetProcAddressW(core,L"FreeLibrary");
    flush=GetProcAddressW(core,L"FlushFileBuffers");
    put(0xfeff); line(L"CEProbe 1.1 / offline only / 05AC:12A8");
    int ok=0;
    if(load && unload && !error) {
        line(L"[Loading IPUSB11.DLL]");
        U m=load(ROOT L"IPUSB11.DLL");
        if(m) {
            size=GetModuleFileNameW(m,path,260);
            if(size && size<260) path[size]=0;
            if(size && size<260 && exact(path,ROOT L"IPUSB11.DLL")) ok=replay(m);
            else line(L"DLL path not confirmed");
            unload(m);
        } else { hex(L"Load error=",GetLastError()); line(L""); }
        line(ok?L"Replay PASS":L"Replay FAILED");
        if(!error) host();
        if(!error) matching(core);
    } else line(L"Loader API unavailable");
    line(L"No driver registration or pairing.\r\n[END]");
    if(!CloseHandle(out)) error=1;
    n=0;
    if(error) add(L"报告写入失败，请检查 U 盘");
    else {
        add(ok?L"驱动离线自检通过":L"驱动离线自检未通过");
        add(L"\r\n未接手机，未安装驱动\r\n报告  ");
        add(filename+sizeof(ROOT)/2-1);
    }
    logbuf[n]=0;
    MessageBoxW(0,logbuf,CAP,0x40000);
    return !ok || error;
}
