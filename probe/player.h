// VPLAY.EXE only opens the five bundled sample names. Separate VP trace even before IPC.
#include "channel.h"
extern U GetModuleHandleW(const C*), GetTickCount(void);
extern void *GetProcAddressW(U,const C*);
extern void Sleep(U);
extern int DispatchMessageW(void*);
static int (*peek)(void*,U,U,U,U);
static U which,ole,com,started,ran,idle0,low,samples;
static Channel local;
static void checkpoint(void) {
    if(!io_error) write_report();
    if(!channel || channel==&local) return;
    U n=channel->count;
    while(n<len && n<LOG_CAP) { channel->log[n]=report[n]; n++; }
    channel->count=n;
}
static void mark(U step,const C *action) {
    add(L"> "); add(action); add(L"\r\n"); checkpoint(); channel->step=step;
}
static U (*load)(const C*),(*unload)(U),(*attributes)(const C*);
typedef int HR;
typedef struct { U a; W b,c; unsigned char d[8]; } Guid;
typedef struct { void **vt; } *Obj;
_Static_assert(sizeof(Guid)==16 && sizeof(Obj)==4,"COM ARM ABI");
#define DSIID(a) {a,0x0ad4,0x11ce,{0xb0,0x3a,0,0x20,0xaf,0x0b,0xa7,0x70}}
static const Guid cls_graph={0xe436ebb3,0x524f,0x11ce,{0x9f,0x53,0,0x20,0xaf,0x0b,0xa7,0x70}};
static const Guid iid_graph=DSIID(0x56a868a9);
static const Guid iid_control=DSIID(0x56a868b1);
static const Guid iid_event=DSIID(0x56a868b6);
static const Guid iid_window=DSIID(0x56a868b4);
static const Guid iid_quality={0x1bd0ecb0,0xf8e2,0x11ce,{0xaa,0xc6,0,0x20,0xaf,0x0b,0x99,0xa3}};
typedef HR (*Query)(Obj,const Guid*,Obj*);
typedef HR (*Call)(Obj);
typedef HR (*Arg)(Obj,U);
typedef HR (*Out)(Obj,void*);
typedef HR (*EnumNext)(Obj,U,Obj*,U*);
typedef HR (*Render)(Obj,const C*,const C*);
typedef HR (*Position)(Obj,int,int,int,int);
typedef HR (*GetEvent)(Obj,U*,U*,U*,U);
typedef HR (*FreeEvent)(Obj,U,U,U);
#define METHOD(obj,index,T) ((T)((obj)->vt[index]))
static HR query(Obj obj,const Guid *id,Obj *out) {
    *out=0;
    return METHOD(obj,0,Query)(obj,id,out);
}
static void release(Obj *obj) {
    if(*obj) { METHOD(*obj,2,Call)(*obj); *obj=0; }
}
static void hex(U n) {
    add(L"0x");
    for(int bit=28;bit>=0;bit-=4) put(L"0123456789ABCDEF"[(n>>bit)&15]);
}
static HR status(const C *name,HR code) {
    add(name); add(L" = "); hex(code); add(L"\r\n"); return code;
}
static U (*idle)(void);
static HR (*create)(const Guid*,void*,U,const Guid*,Obj*);
static void (*uninit)(void);
static Obj graph,ctl,events,vw,quality;
static U available(void) {
    Mem m;
    m.size=sizeof(m);
    GlobalMemoryStatus(&m);
    return m.freeRam;
}
static U setup(void) {
    mark(1,L"Load ole32");
    U core=GetModuleHandleW(L"coredll.dll");
    if(!core) { add(L"No coredll handle\r\n"); return 0; }
    load=GetProcAddressW(core,L"LoadLibraryW");
    unload=GetProcAddressW(core,L"FreeLibrary");
    peek=GetProcAddressW(core,L"PeekMessageW");
    attributes=GetProcAddressW(core,L"GetFileAttributesW");
    idle=GetProcAddressW(core,L"GetIdleTime");
    if(!load) add(L"Missing LoadLibraryW\r\n");
    if(!unload) add(L"Missing FreeLibrary\r\n");
    if(!peek) add(L"Missing PeekMessageW\r\n");
    if(!attributes) add(L"No GetFileAttributesW, skip file precheck\r\n");
    if(!load || !unload || !peek) return 0;
    add(L"\r\n[COM]\r\n"); checkpoint();
    ole=load(L"\\Windows\\ole32.dll");
    if(!ole) { field(L"Load error: ",GetLastError()); add(L"\r\n"); return 0; }
    HR (*init)(void*,U)=GetProcAddressW(ole,L"CoInitializeEx");
    create=GetProcAddressW(ole,L"CoCreateInstance");
    uninit=GetProcAddressW(ole,L"CoUninitialize");
    if(!init || !create || !uninit) { add(L"COM exports unavailable\r\n"); return 0; }
    mark(2,L"CoInitializeEx");
    com=status(L"CoInitializeEx",init(0,0))>=0;
    return com;
}
static void filters(void) {
    Obj list=0;
    if(status(L"EnumFilters",METHOD(graph,5,Out)(graph,&list))<0 || !list) return;
    for(U i=0;i<16;i++) {
        Obj filter=0; U n=0;
        if(METHOD(list,3,EnumNext)(list,1,&filter,&n)!=0 || !filter) break;
        struct { C name[128]; Obj owner; } info;
        info.owner=0;
        add(L"Filter: ");
        if(METHOD(filter,12,Out)(filter,&info)>=0) {
            for(U j=0;j<128 && info.name[j];j++) put(info.name[j]>=32?info.name[j]:' ');
            release(&info.owner);
        }
        Guid cls;
        if(METHOD(filter,3,Out)(filter,&cls)>=0) { add(L" id32="); hex(cls.a); }
        if(!quality && query(filter,&iid_quality,&quality)>=0 && quality) add(L" [IQualProp]");
        add(L"\r\n");
        release(&filter);
    }
    release(&list);
}
static void metrics(void) {
    U elapsed=GetTickCount()-started;
    field(L"Run elapsed ms: ",elapsed);
    field(L"\r\nSample count: ",samples);
    field(L"\r\nMinimum sampled free RAM: ",low);
    if(idle && idle0!=0xffffffff && elapsed) {
        U now=idle(),diff=now-idle0;
        if(now!=0xffffffff && diff<=elapsed && elapsed<60000) {
            field(L"\r\nSystem idle ms: ",diff);
            U busyMs=(elapsed-diff)*100,percent=0;
            while(busyMs>=elapsed) { ++percent; busyMs-=elapsed; }
            field(L"\r\nSystem busy percent estimate: ",percent);
        }
    }
    add(L"\r\n");
    if(quality) {
        // Keep the six raw LONGs, as CE and desktop header descriptions differ.
        add(L"IQualProp slots 3..8:");
        for(U i=3;i<=8;i++) {
            U value=0;
            put(' ');
            if(METHOD(quality,i,Out)(quality,&value)>=0) number(value);
            else put('-');
        }
        add(L"\r\n");
    } else add(L"IQualProp unavailable\r\n");
}
static void teardown(void) {
    if(ran) { mark(10,L"Stop"); if(!channel->stop) metrics(); status(L"Stop",METHOD(ctl,9,Call)(ctl)); ran=0; }
    if(vw) {
        METHOD(vw,19,Arg)(vw,0); // hide before detaching
    }
    release(&quality); release(&vw); release(&events); release(&ctl); release(&graph);
}
static void video_shutdown(void) {
    teardown();
    mark(11,L"COM cleanup");
    if(com) { uninit(); com=0; }
    if(ole) { unload(ole); ole=0; }
}
static U start_clip(void) {
    const C *file=clipname(which);
    add(L"\r\n["); add(file); add(L"]\r\n"); checkpoint();
    if(attributes && attributes(file)==0xffffffff) { field(L"File error: ",GetLastError()); add(L"\r\n"); return 0; }
    field(L"Free RAM before graph: ",available()); add(L"\r\n");
    mark(3,L"Create graph");
    if(status(L"CoCreateInstance",create(&cls_graph,0,1,&iid_graph,&graph))<0 || !graph) return 0;
    mark(4,L"Control interfaces");
    if(status(L"IMediaControl",query(graph,&iid_control,&ctl))<0 || !ctl) return 0;
    status(L"IMediaEvent",query(graph,&iid_event,&events));
    mark(5,L"RenderFile");
    if(channel->stop) return 0;
    U t=GetTickCount();
    HR hr=status(L"RenderFile",METHOD(graph,13,Render)(graph,file,0));
    field(L"Build ms: ",GetTickCount()-t); add(L"\r\n"); checkpoint();
    if(channel->stop) return 0;
    mark(6,L"Filter enumeration");
    filters();
    if(hr<0) return 0;
    mark(7,L"Video window");
    if(status(L"IVideoWindow",query(graph,&iid_window,&vw))>=0 && vw) {
        // Keep the renderer independent of the controller's window and message queue.
        status(L"Popup",METHOD(vw,9,Arg)(vw,0x80000000));
        status(L"Video area",METHOD(vw,39,Position)(vw,80,8,640,384));
        status(L"Visible",METHOD(vw,19,Arg)(vw,0xffffffff));
    }
    mark(8,L"Run");
    if(channel->stop) return 0;
    low=available(); samples=1;
    started=GetTickCount(); idle0=idle?idle():0xffffffff;
    if(status(L"Run",METHOD(ctl,7,Call)(ctl))<0) return 0;
    ran=1; mark(9,L"Playing"); return 1;
}
static U poll_clip(void) {
    U free=available(); samples++;
    if(free<low) low=free;
    if(events) for(int i=0;i<12;i++) {
        U code=0,a=0,b=0;
        HR hr=METHOD(events,8,GetEvent)(events,&code,&a,&b,0);
        if(hr!=0) break;
        METHOD(events,12,FreeEvent)(events,code,a,b);
        if(code==1 || code==2 || code==3 || code==0x18) {
            field(L"Event: ",code); add(L" status="); hex(a); add(L"\r\n");
            return code==1 && (int)a>=0 ? 1:2;
        }
    }
    if(GetTickCount()-started>=14000) { add(L"No completion in 14s\r\n"); return 3; }
    return 0;
}

// Accept only the controller's fixed token, with or without an executable prefix.
static U clip_arg(const C *line) {
    if(!line) return 5;
    U n=0;
    while(n<512 && line[n]) n++;
    if(n==512) return 5;
    while(n && (line[n-1]==' ' || line[n-1]=='\t')) n--;
    if(n<6 || (n>6 && line[n-7]!=' ' && line[n-7]!='\t')) return 5;
    const C *arg=line+n-6;
    for(U i=0;i<5;i++) if(arg[i]!=L"CE07_"[i]) return 5;
    return arg[5]>='0' && arg[5]<='4' ? arg[5]-'0':5;
}
static int done(U code) {
    if(channel==&local) channel=0;
    disconnect();
    if(output) CloseHandle(output);
    return code;
}
int entry(void) {
    U n=GetModuleFileNameW(0,path,260);
    if(n>=260) return 0x6710;
    while(n && path[n-1]!='\\') n--;
    if(!usb_path(path,n)) return 0x6710;
    io_error=save(n);
    put(0xfeff); add(L"VPLAY 0.7 entry\r\n");
    field(L"Entry tick: ",GetTickCount()); add(L"\r\n");
    if(!io_error) { add(path+n); add(L"\r\n"); }
    else { field(L"Trace open error: ",io_error); add(L"\r\n"); }
    checkpoint();
    U core=GetModuleHandleW(L"coredll.dll");
    const C *(*cmd)(void)=core?GetProcAddressW(core,L"GetCommandLineW"):0;
    if(core) flush=GetProcAddressW(core,L"FlushFileBuffers");
    U arg=clip_arg(cmd?cmd():0);
    field(L"Argument (5=none): ",arg); add(L"\r\n> Connect\r\n"); checkpoint();
    int mapped=connect_session();
    field(L"Mapped: ",mapped); field(L" mapping last error: ",map_error);
    field(L" view error: ",view_error); add(L"\r\n");
    if(mapped && channel->magic==SESSION_MAGIC) {
        which=channel->clip;
        if(which>=5 || channel->step || channel->stop || (arg<5 && which!=arg)) {
            add(L"Session stale, stopped or mismatched\r\n");
            write_report();
            return done(0x6711);
        }
        add(L"Shared session\r\n");
    } else {
        if(mapped) { add(L"Unexpected magic: "); hex(channel->magic); add(L"\r\n"); }
        disconnect();
        if(arg>=5) { add(L"No active session or valid clip\r\n"); checkpoint(); return done(0x6712); }
        channel=&local;
        which=arg;
        add(L"Command line fallback\r\n");
    }
    field(L"Clip: ",which); add(L"\r\n"); checkpoint();
    U result=2;
    if(setup() && !channel->stop && start_clip()) {
        result=0;
        while(!result && !channel->stop) {
            U msg[16];
            for(int i=0;i<16 && peek(msg,0,0,0,1);i++) {
                if(msg[1]==18) { result=2; break; }
                DispatchMessageW(msg);
            }
            if(!result) result=poll_clip();
            if(!result) Sleep(100);
        }
    }
    if(channel->stop) result=4;
    video_shutdown();
    field(L"Worker result: ",result); add(L"\r\n[VP END]\r\n");
    checkpoint();
    channel->outcome=result;
    channel->step=12;
    return done(EXIT_BASE+result);
}
