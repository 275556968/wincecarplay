/* WinCE 6 ARM. Inventory only. Never load a candidate codec or open a device. */
typedef unsigned int U;
typedef unsigned short C;
typedef int I;
#define BAD 0xffffffffu
#define HKLM 0x80000002u
#define HKCR 0x80000000u
typedef struct { U attr, times[6], hi, lo, oid; C name[260]; } Find;
typedef struct { U size, usage, pid, fields[6]; C name[260]; U base, key; } Process;
typedef struct { U size, fields[7]; C name[256], path[260]; U extra[8]; } Module;
typedef struct { C arch, reserved; U page, min, max, mask, cores, type, gran; C level, rev; } System;
extern U CreateFileW(const C*,U,U,void*,U,U,U);
extern I WriteFile(U,const void*,U,U*,void*),CloseHandle(U),FindClose(U),FindNextFileW(U,Find*);
extern U FindFirstFileW(const C*,Find*),GetLastError(void),GetTickCount(void),GetForegroundWindow(void),GetWindowThreadProcessId(U,U*);
extern void GetSystemInfo(System*),Sleep(U);
extern U LoadLibraryW(const C*),GetModuleHandleW(const C*);
extern void *GetProcAddressW(U,const C*);
extern I FreeLibrary(U),MessageBoxW(U,const C*,const C*,U);
static U file,used,failed,dirs,entries,dlls,hits,limited,scanStart;
static C buf[2048], report[]=L"\\Storage Card\\CEProbe\\HW00.TXT";
static void flush(void){
    U n=0;
    if(used && !failed && (!WriteFile(file,buf,used*2,&n,0)||n!=used*2)) failed=1;
    used=0;
}
static void put(C c){buf[used++]=c; if(used==2048)flush();}
static void text(const C *s){while(*s){C c=*s++;put(c<32?' ':c);}}
static void line(void){put(13);put(10);}
static void number(U n){U q=(U)(((unsigned long long)n*0xcccccccdULL)>>35); if(q)number(q); put('0'+n-q*10);}
static void field(const C *s,U n){text(s);number(n);}
static U len(const C *s){U i=0;while(s[i])i++;return i;}
static C lower(C c){return c>='A'&&c<='Z'?c+32:c;}
static I match(const C *s,const C *q){while(*q && lower(*s)==*q){s++;q++;}return !*q;}
static I candidate(const C *s){
    static const C *const keys[]={L"264",L"avc",L"mved",L"vpu",L"vdec",L"pvr",L"power vr",L"powervr",L"omx",L"openmax",L"codec",L"decoder",L"video",L"vid",L"dshow",L"filter",L"divx",L"mpeg",L"m4v",L"vda",L"stagefright",L"surf",L"render",L"player",L"dsp",L"vfp",0};
    for(;*s;s++)for(U i=0;keys[i];i++)if(match(s,keys[i]))return 1;
    return 0;
}
static I join(C *out,const C *dir,const C *name){
    if(len(dir)+len(name)+2>260){limited++;text(L"PATH_LIMIT ");text(dir);line();return 0;}
    while(*dir)*out++=*dir++;
    *out++='\\';while(*name)*out++=*name++;*out=0;return 1;
}
static void scan(const C *dir,U depth){
    static Find rows[10];static C paths[10][260];
    Find *r=rows+depth; C *path=paths[depth];
    if(!join(path,dir,L"*"))return;
    U h=FindFirstFileW(path,r);
    if(h==BAD){field(L"DIR_ERROR ",GetLastError());put(' ');text(dir);line();return;}
    dirs++;
    do{
        if(failed||entries>=50000||dirs>=2000||GetTickCount()-scanStart>60000){limited++;text(L"SCAN_LIMIT");line();break;}
        entries++;r->name[259]=0; C *s=r->name; U n=len(s);
        if(r->attr&16){
            if(!n||(s[0]=='.'&&(!s[1]||(s[1]=='.'&&!s[2]))))continue;
            if(depth==9||(r->attr&0x400)){limited++;text(L"SKIP_DIR ");text(dir);put('\\');text(s);line();}
            else if(join(path,dir,s))scan(path,depth+1);
        }else if(n>=4&&(match(s+n-4,L".dll")||match(s+n-4,L".ax")||match(s+n-4,L".acm"))){
            I hit=candidate(s);dlls++;hits+=hit;
            field(hit?L"HIT ":L"LIB ",r->lo);field(L" hi=",r->hi);field(L" attr=",r->attr);put(' ');text(dir);put('\\');text(s);line();
        }
    }while(FindNextFileW(h,r));
    U err=GetLastError();if(err&&err!=18){field(L"DIR_END ",err);put(' ');text(dir);line();}
    FindClose(h);
}
static U (*openKey)(U,const C*,U,U,U*),(*enumKey)(U,U,C*,U*,U*,C*,U*,void*),(*query)(U,const C*,U*,U*,void*,U*),(*closeKey)(U);
static void value(U k,const C *name,C *dst){
    U type=0,bytes=518;dst[0]=0;
    if(query(k,name,0,&type,dst,&bytes)||type!=1||bytes>518)dst[0]=0;
    else dst[bytes/2]=0;
}
static void registry(U root,const C *path,U cls){
    U key,rc=openKey(root,path,0,0,&key);text(L"REG ");text(path);field(L" rc=",rc);line();if(rc)return;
    U i=0,unreadable=0;
    for(;i<2048&&!failed;i++){
        C name[260],a[260],b[260],d[260]; U n=260,k,server;
        rc=enumKey(key,i,name,&n,0,0,0,0);if(rc==259)break;
        if(rc||n>=260){field(L"REG_ERROR ",rc);line();limited++;break;}name[n]=0;
        if(openKey(key,name,0,0,&k)){unreadable++;continue;}
        value(k,cls?L"":L"Dll",a);b[0]=d[0]=0;
        if(cls)value(k,L"FriendlyName",b);
        if(cls&&!openKey(k,L"InprocServer32",0,0,&server)){value(server,L"",d);closeKey(server);}
        if(!cls){value(k,L"Name",b);value(k,L"Key",d);if(!b[0])value(k,L"Prefix",b);}
        if(!cls||candidate(a)||candidate(b)||candidate(d)||candidate(name)){
            text(L"  ");text(name);put('|');text(a);put('|');text(b);put('|');text(d);line();
        }
        closeKey(k);
    }
    if(i==2048)limited++;
    field(L"keys=",i);field(L" unreadable=",unreadable);line();closeKey(key);
}
static U (*snap)(U,U),(*closeSnap)(U),(*idle)(void);
static I (*procFirst)(U,Process*),(*procNext)(U,Process*),(*modFirst)(U,Module*),(*modNext)(U,Module*);
static U moduleSize;
static void modules(U pid){
    static Module m;
    U h=snap(8,pid);if(!h||h==BAD){field(L" MOD_ERROR ",GetLastError());line();return;}
    /* CE SDK variants append flags to MODULEENTRY32. Only consume the common name. */
    static const U sizes[]={1068,1064,1072};I ok=0;
    for(U i=0;i<3&&!ok;i++){
        m.size=moduleSize?moduleSize:sizes[i];ok=modFirst(h,&m);
        if(ok)moduleSize=m.size;
        if(moduleSize)break;
    }
    if(!ok){field(L" MOD_FIRST_ERROR ",GetLastError());line();}
    U count=0;
    while(ok&&count<512){
        m.name[255]=0;put('|');text(m.name);count++;m.size=moduleSize;ok=modNext(h,&m);
    }
    if(ok){limited++;text(L" MOD_LIMIT");}
    else if(count){U err=GetLastError();if(err&&err!=18)field(L" MOD_END_ERROR ",err);}
    line();closeSnap(h);
}
static void snapshot(U all){
    static Process p;U pid=0;
    GetWindowThreadProcessId(GetForegroundWindow(),&pid);field(L"FG ",pid);line();
    if(!snap)return;
    if(!all){if(pid)modules(pid);return;}
    U h=snap(2,0);
    if(!h||h==BAD){field(L"PROC_ERROR ",GetLastError());line();return;}
    p.size=sizeof(p);I ok=procFirst(h,&p);if(!ok){field(L"PROC_FIRST_ERROR ",GetLastError());line();}
    for(U i=0;ok;i++){
        if(i==128){limited++;text(L"PROC_LIMIT");line();break;}
        p.name[259]=0;field(L"PID ",p.pid);put(' ');text(p.name);line();
        if(p.pid)modules(p.pid);
        p.size=sizeof(p);ok=procNext(h,&p);
    }
    closeSnap(h);
}
#define LOOK(var,lib,name) var=GetProcAddressW(lib,L##name)
static void collect(void){
    static const C *const roots[]={L"\\Windows",L"\\StaticStore",L"\\Program Files",L"\\ResidentFlash",L"\\NandFlash",L"\\Flash Disk",L"\\ResidentFlash2",0};
    System sys;GetSystemInfo(&sys);U core=GetModuleHandleW(L"coredll.dll");
    put(0xfeff);text(L"HWPROBE 1 | H.264 High/CABAC support UNKNOWN | HIT=name hint only");line();
    field(L"arch=",sys.arch);field(L" cpu=",sys.type);field(L" cores=",sys.cores);field(L" level=",sys.level);field(L" rev=",sys.rev);line();
    scanStart=GetTickCount();
    for(U i=0;roots[i]&&!failed;i++){text(L"ROOT ");text(roots[i]);line();scan(roots[i],0);flush();}
    field(L"dirs=",dirs);field(L" entries=",entries);field(L" libs=",dlls);field(L" hits=",hits);line();
    LOOK(openKey,core,"RegOpenKeyExW");LOOK(enumKey,core,"RegEnumKeyExW");LOOK(query,core,"RegQueryValueExW");LOOK(closeKey,core,"RegCloseKey");
    if(openKey&&enumKey&&query&&closeKey){
        U cpuKey;
        if(!openKey(HKLM,L"Hardware\\Description\\System\\CentralProcessor\\0",0,0,&cpuKey)){
            C cpu[260];value(cpuKey,L"ProcessorNameString",cpu);text(L"processor=");text(cpu);
            value(cpuKey,L"Identifier",cpu);text(L" model=");text(cpu);line();closeKey(cpuKey);
        }
        registry(HKLM,L"Drivers\\BuiltIn",0);registry(HKLM,L"Drivers\\Active",0);
        registry(HKLM,L"Software\\Microsoft\\DirectShow\\Filters",0);
        registry(HKCR,L"Filter",0);registry(HKCR,L"CLSID",1);
    }else{text(L"REG_UNAVAILABLE");line();}
    flush();if(failed)return;
    U th=LoadLibraryW(L"toolhelp.dll");
    if(th){
        LOOK(snap,th,"CreateToolhelp32Snapshot");LOOK(closeSnap,th,"CloseToolhelp32Snapshot");
        LOOK(procFirst,th,"Process32First");LOOK(procNext,th,"Process32Next");
        LOOK(modFirst,th,"Module32First");LOOK(modNext,th,"Module32Next");
        if(!closeSnap||!procFirst||!procNext||!modFirst||!modNext)snap=0;
    }
    if(!snap){text(L"MODULES_UNAVAILABLE");line();}
    LOOK(idle,core,"GetIdleTime");if(!idle){text(L"IDLE_UNAVAILABLE");line();}
    text(L"BASELINE");line();snapshot(1);flush();
    if(!failed&&MessageBoxW(0,L"清单已采集。点确定后用原厂播放器依次播放 A 到 E。采样约 3 分钟，结束会提示。取消只保存清单。",L"HWProbe 1",1)==1){
        U t0=GetTickCount(),last=t0,prev=idle?idle():BAD;
        for(U i=1;i<=45&&!failed;i++){
            U elapsed=GetTickCount()-t0;if(elapsed>=180000)break;
            if(elapsed<i*4000)Sleep(i*4000-elapsed);else if(i%5)continue;
            U now=GetTickCount(),cur=idle?idle():BAD;
            field(L"T_ms=",now-t0);field(L" dt=",now-last);
            if(prev!=BAD&&cur!=BAD&&cur-prev<=now-last)field(L" idle_ms=",cur-prev);
            else text(L" idle_ms=NA");
            line();prev=cur;last=now;snapshot(i%5==0);flush();
        }
    }else{text(L"INVENTORY_ONLY");line();}
    if(th)FreeLibrary(th);
    field(L"END limits=",limited);field(L" moduleSize=",moduleSize);line();flush();
}
void entry(void){
    U n=len(report);
    for(U i=0;i<100;i++){
        report[n-6]='0'+i/10;report[n-5]='0'+i%10;
        file=CreateFileW(report,0x40000000,1,0,1,0x80,0);
        if(file!=BAD&&file){collect();if(!CloseHandle(file))failed=1;
            MessageBoxW(0,failed?L"写入失败，请检查 SD 卡空间。":report,failed?L"HWProbe 错误":L"HWProbe 已保存",0);return;}
        U err=GetLastError();if(err!=80&&err!=183)break;
    }
    MessageBoxW(0,L"无法新建报告，请检查 Storage Card 下的 CEProbe 目录、剩余空间和 HW00 至 HW99 文件。",L"HWProbe 错误",0);
}
