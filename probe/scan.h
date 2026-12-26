// Included only in SCAN.EXE. Report into the verified USB directory only.
typedef struct { U attributes,times[6],high,low,oid; C name[260]; } Find;
_Static_assert(sizeof(Find)==560,"CE find data");
extern U FindFirstFileW(const C*, Find*);
extern U FindNextFileW(U,Find*);
extern U FindClose(U);
extern U GetModuleHandleW(const C*);
extern void* GetProcAddressW(U,const C*);
static U core;
static void* lookup(const C *api) {
    return core ? GetProcAddressW(core,api) : 0;
}
static void line(const C *s) { add(s); add(L"\r\n"); }
static void section(const C *title) { add(L"\r\n["); add(title); line(L"]"); }
static void clean(const C *s,U count) {
    for(U i=0;i<count && s[i];i++) put(s[i]<32?' ':s[i]);
}
static void unavailable(void) { line(L"unavailable"); }
static void failure(U err) { field(L"error ",err); line(L""); }

static void files(const C *pattern,int dirs,U max) {
    Find data;
    section(pattern);
    U h=FindFirstFileW(pattern,&data);
    if(h==0xffffffff) { failure(GetLastError()); return; }
    U index=0;
    for(;;) {
        if((!!(data.attributes&16))==dirs) {
            clean(data.name,260);
            line(L"");
        }
        if(++index>=max || len>=LIMIT-1) { line(L"[limit]"); break; }
        if(!FindNextFileW(h,&data)) {
            U err=GetLastError();
            if(err!=18 && err) failure(err);
            break;
        }
    }
    FindClose(h);
}

typedef U (*Spi)(U,U,void*,U);
static void platform(Spi spi,U id,const C *title) {
    C buf[260];
    add(title);
    buf[0]=0;
    if(spi && spi(id,128,buf,0)) { clean(buf,128); line(L""); }
    else unavailable();
}
static void display(void) {
    section(L"Display caps");
    U (*dcGet)(U)=lookup(L"GetDC");
    int (*caps)(U,U)=lookup(L"GetDeviceCaps");
    int (*release)(U,U)=lookup(L"ReleaseDC");
    if(!dcGet || !release || !caps) { unavailable(); return; }
    U dc=dcGet(0);
    if(!dc) { unavailable(); return; }
    field(L"BitsPixel: ",caps(dc,12)); field(L"  Planes: ",caps(dc,14));
    field(L"\r\nDPI X: ",caps(dc,88)); field(L"  Y: ",caps(dc,90));
    field(L"\r\nRasterCaps: ",caps(dc,38)); line(L"");
    release(0,dc);
}
typedef struct {
    W mid,pid; U version; C name[32]; U formats; W channels,reserved; U support;
} Wave;
_Static_assert(sizeof(Wave)==84,"wave caps");
static void wave(int output) {
    section(output ? L"WaveOut" : L"WaveIn");
    U (*devices)(void)=lookup(output?L"waveOutGetNumDevs":L"waveInGetNumDevs");
    U (*query)(U,Wave*,U)=lookup(output?L"waveOutGetDevCaps":L"waveInGetDevCaps");
    if(!devices) { unavailable(); return; }
    U count=devices();
    field(L"Count: ",count); line(L"");
    if(!query) { unavailable(); return; }
    for(U i=0;i<count && i<8;i++) {
        Wave w;
        U err=query(i,&w,output?84:80);
        if(err) { failure(err); continue; }
        clean(w.name,32);
        field(L" channels=",w.channels); field(L" formats=",w.formats); line(L"");
    }
}
typedef U (*OpenKey)(U,const C*,U,U,U*);
typedef U (*ReadValue)(U,const C*,U*,U*,void*,U*);
typedef U (*EnumKey)(U,U,C*,U*,U*,C*,U*,void*);
typedef U (*CloseKey)(U);
static OpenKey openKey;
static ReadValue readValue;
static EnumKey enumKey;
static CloseKey closeKey;
static void value(U k,const C *name) {
    C data[256]; U bytes=sizeof(data),type=0;
    if(readValue(k,name,0,&type,data,&bytes) || type!=1 || bytes>sizeof(data)) return;
    add(L"  "); add(name); put('='); clean(data,bytes/2);
}
// List subkey names only. For Drivers\Active show device name and config path.
static void keys(const C *sub,int active) {
    U k;
    section(sub);
    U result=openKey(0x80000002,sub,0,0,&k);
    if(result) { failure(result); return; }
    U i;
    for(i=0;i<128 && len<LIMIT-1;i++) {
        C name[256]; U chars=256;
        U err=enumKey(k,i,name,&chars,0,0,0,0);
        if(err==259) break;
        if(err || chars>=256) { failure(err?err:234); break; }
        name[chars]=0;
        clean(name,chars);
        if(active && readValue) {
            U child;
            if(!openKey(k,name,0,0,&child)) {
                value(child,L"Name"); value(child,L"Key");
                closeKey(child);
            }
        }
        line(L"");
    }
    if(i==128) line(L"[limit]");
    closeKey(k);
}
static void drivers(void) {
    section(L"HKLM");
    openKey=lookup(L"RegOpenKeyExW");
    enumKey=lookup(L"RegEnumKeyExW");
    closeKey=lookup(L"RegCloseKey");
    readValue=lookup(L"RegQueryValueExW");
    if(!openKey || !enumKey || !closeKey) { unavailable(); return; }
    keys(L"Drivers\\Active",1);
    keys(L"Drivers\\BuiltIn",0);
    keys(L"Drivers\\USB\\ClientDrivers",0);
    keys(L"Drivers\\USB\\LoadClients",0);
    keys(L"System\\StorageManager\\Profiles",0);
    keys(L"Drivers\\Display",0);
    keys(L"Software\\Microsoft\\DirectShow\\Filters",0);
}
static void scan(void) {
    core=GetModuleHandleW(L"coredll.dll");
    section(L"Platform");
    Spi spi=lookup(L"SystemParametersInfoW");
    platform(spi,257,L"Type: ");
    platform(spi,258,L"OEM: ");
    platform(spi,262,L"Manufacturer: ");
    display();
    wave(1); wave(0);
    files(L"\\*",1,128);
    drivers();
    files(L"\\Windows\\*.ax",0,128);
    files(L"\\Windows\\*.acm",0,128);
    files(L"\\Windows\\*.drv",0,128);
    files(L"\\Windows\\*.dll",0,1536);
    files(L"\\Windows\\*.exe",0,512);
    line(L"[END]");
}
