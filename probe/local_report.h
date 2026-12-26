// Shared offline CE report writer. Creator never overwrites a previous run.
#define USB L"\\USB Disk\\CEProbe\\"
#define BAD 0xffffffffu
#define LIMIT 4096
#define COUNT(a) (sizeof(a)/sizeof(*(a)))
extern U GetModuleFileNameW(U,C*,U), GetModuleHandleW(const C*), GetLastError(void), GetTickCount(void);
extern void *GetProcAddressW(U,const C*);
extern U CreateFileW(const C*,U,U,void*,U,U,void*), CloseHandle(U);
extern U WriteFile(U,const void*,U,U*,void*), ReadFile(U,void*,U,U*,void*);
extern U MessageBoxW(U,const C*,const C*,U);
static U core,used,overflow,cleanup;
static C report[LIMIT],back[LIMIT],path[260];
static U (*load)(const C*), (*unload)(U), (*flush)(U);
static void *proc(U module,const C *name) {
    return module?GetProcAddressW(module,name):0;
}
static void put(C c) { if(used<LIMIT) report[used++]=c; else overflow=1; }
static void add(const C *s) { while(*s) put(*s++); }
static void field(const C *key,U n) {
    static const U digits[]={1000000000,100000000,10000000,1000000,100000,10000,1000,100,10,1};
    U show=0;
    add(key); put('=');
    for(U i=0;i<COUNT(digits);i++) {
        U digit=0;
        while(n>=digits[i]) { n-=digits[i]; digit++; }
        if(digit || show || digits[i]==1) { put('0'+digit); show=1; }
    }
}
static void nl(void) { add(L"\r\n"); }
static int equal(const B *a,const B *b,U n) {
    for(U i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}
static void wipe(B *data,U n) {
    volatile B *p=data;
    for(U i=0;i<n;i++) p[i]=0;
}
static const C pattern[]=USB REPORT_PATTERN;
static C fileName[COUNT(pattern)];
static U save(void) {
    if(overflow || !flush) return 0;
    for(U i=0;i<COUNT(pattern);i++) fileName[i]=pattern[i];
    U handle=BAD;
    for(U n=1;n<=99;n++) {
        U tens=0,ones=n;
        while(ones>=10) { tens++; ones-=10; }
        fileName[COUNT(fileName)-7]='0'+tens;
        fileName[COUNT(fileName)-6]='0'+ones;
        handle=CreateFileW(fileName,0x40000000u,0,0,1,0x80,0);
        if(handle!=BAD) break;
        U err=GetLastError();
        if(err!=80 && err!=183) return 0;
    }
    if(handle==BAD) return 0;
    U count=0,bytes=used*2;
    U ok=WriteFile(handle,report,bytes,&count,0) && count==bytes && flush(handle);
    if(!CloseHandle(handle) || !ok) return 0;
    handle=CreateFileW(fileName,0x80000000u,1,0,3,0x80,0);
    if(handle==BAD) return 0;
    count=0;
    ok=ReadFile(handle,back,sizeof(back),&count,0) && count==bytes &&
       equal((const B*)report,(const B*)back,bytes);
    return CloseHandle(handle) && ok;
}
static void show(const C *message) { MessageBoxW(0,message,CAP,0x40000); }
