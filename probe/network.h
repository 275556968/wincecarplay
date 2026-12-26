// Local interface inventory only. Never opens a socket, changes settings or enumerates SSIDs.
extern U CreateThread(void*,U,U(*)(void*),void*,U,U*);
extern U WaitForSingleObject(U,U);
#include "iptables.h"
typedef struct {
    Interfaces links;
    Addresses ips;
    U ifErr,ipErr,wErr,wireless;
} Sample;
static Sample samples[3];
static U attempt,stageNo,playing,worker,started,failed,wifi,usable,localOnly,ipOnWifi;
static const C *notice;
static U inspect(void *param) {
    Sample *s=param;
    U core=GetModuleHandleW(L"coredll.dll");
    U (*load)(const C*)=core?GetProcAddressW(core,L"LoadLibraryW"):0;
    U (*unload)(U)=core?GetProcAddressW(core,L"FreeLibrary"):0;
    if(!load || !unload) return 0;
    if(stageNo==1) {
        U lib=load(L"\\Windows\\iphlpapi.dll");
        s->ifErr=read_table(lib,L"GetIfTable",&s->links.n,sizeof(s->links),sizeof(Interface),32);
        s->ipErr=read_table(lib,L"GetIpAddrTable",&s->ips.n,sizeof(s->ips),sizeof(Address),64);
        if(!s->ifErr) for(U i=0;i<s->links.n;i++) {
            Interface *it=s->links.row+i;
            if(it->physLen>8 || it->descLen>256 || !it->idx) { s->ifErr=BAD_LAYOUT; break; }
        }
        if(lib) unload(lib);
    } else {
        U lib=load(L"\\Windows\\wzcsapi.dll");
        U (*enumerate)(void*,WirelessList*)=lib?GetProcAddressW(lib,L"WZCEnumInterfaces"):0;
        U (*release)(void*)=GetProcAddressW(core,L"LocalFree");
        WirelessList list={0,0};
        if(enumerate && release) {
            s->wErr=enumerate(0,&list);
            if(!s->wErr) {
                if(list.count>64 || (list.count && !list.items)) s->wErr=BAD_LAYOUT;
                else s->wireless=list.count;
                if(list.items) release(list.items);
            }
        } else s->wErr=lib?NO_API:NO_LIB;
        if(lib) unload(lib);
    }
    return 0;
}
static Sample *current(void) { return samples+attempt-1; }
static void log_tables(Sample *s) {
    field(L"GetIfTable status=",s->ifErr);
    if(!s->ifErr) {
        field(L" rows=",s->links.n);
        for(U i=0;i<s->links.n;i++) {
            Interface *it=s->links.row+i;
            field(L"\r\n  interface=",it->idx); field(L" type=",it->type);
            field(L" admin=",it->admin); field(L" oper=",it->oper); field(L" MTU=",it->mtu);
            if(it->type==71) wifi++;
        }
    }
    field(L"\r\nGetIpAddrTable status=",s->ipErr);
    if(!s->ipErr) {
        field(L" rows=",s->ips.n);
        for(U i=0;i<s->ips.n;i++) {
            Address *ip=s->ips.row+i;
            U a=ip->addr&255,b=(ip->addr>>8)&255,type=0;
            if(!s->ifErr) for(U j=0;j<s->links.n;j++)
                if(s->links.row[j].idx==ip->idx) type=s->links.row[j].type;
            field(L"\r\n  interface=",ip->idx); add(L" address=");
            if(!a || a>=224 || (ip->flags&0x48)) add(L"inactive");
            else if(a==127 || type==24) add(L"loopback");
            else if(a==169 && b==254) { localOnly++; add(L"link-local"); }
            else {
                usable++;
                if(type==71) ipOnWifi++;
                if(a==172 && b==20 && ((ip->addr>>16)&255)==10) add(L"172.20.10.x");
                else if(a==10 || (a==172 && b>=16 && b<32) || (a==192 && b==168)) add(L"private");
                else add(L"other");
            }
        }
    }
    field(L"\r\nWLAN type count=",wifi); field(L" IPv4 candidates=",usable);
    field(L" link-local=",localOnly); field(L" WLAN IPv4=",ipOnWifi);
    add(L"\r\n"); checkpoint();
}
static void paint(U dc) {
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    fill(dc,40,24,46,60,AQUA);
    text(dc,53,10,297,74,BRIGHT,big,L"CEProbe  0.9");
    text(dc,360,12,760,72,DIM,small,L"本机网络    /    只读检测");
    if(!attempt) {
        text(dc,20,85,780,152,BRIGHT,big,L"停车后测试，保持 U 盘插入");
        text(dc,20,164,780,212,AQUA,small,L"检查无线网卡与网络地址，无需插手机");
        text(dc,20,218,780,271,DIM,small,L"不更改车机设置，不会自动连接热点");
    } else if(playing) {
        text(dc,20,105,780,192,BRIGHT,big,stageNo==1?L"正在读取本机接口和地址":L"正在查询无线网卡");
        text(dc,20,211,780,270,DIM,small,L"请勿拔出 U 盘");
    } else if(notice) {
        text(dc,20,107,780,185,GOLD,big,notice);
        text(dc,20,200,780,261,DIM,small,L"请保存并退出，保留 U 盘报告");
    } else {
        Sample *s=current();
        fill(dc,40,85,760,158,PANEL);
        fill(dc,40,168,760,241,PANEL);
        text(dc,48,85,271,158,DIM,small,L"无线接口");
        text(dc,275,85,750,158,wifi||s->wireless?AQUA:GOLD,big,
            wifi||s->wireless?L"系统报告有无线接口":s->wErr?L"无法确认":L"未枚举到无线接口");
        text(dc,48,168,271,241,DIM,small,L"本机 IPv4");
        text(dc,275,168,750,241,usable?AQUA:GOLD,big,
            s->ipErr?L"无法读取":ipOnWifi?L"无线接口有地址":usable?L"检测到网络地址":localOnly?L"仅链路本地地址":L"未检测到可用地址");
        text(dc,25,244,775,292,DIM,small,L"有地址也需另测手机连通性，请保存结果");
    }
    if(!playing && !failed && attempt<3) {
        fill(dc,40,300,760,378,AQUA);
        text(dc,40,300,760,378,BG,big,attempt?L"重新检测":L"开始检测    START");
    }
    fill(dc,40,401,760,471,PANEL);
    text(dc,40,401,760,471,io_error?GOLD:BRIGHT,small,
        io_error?L"写入失败    EXIT":playing?L"停止并保存    STOP":L"保存并退出    SAVE AND EXIT");
}
static U hit(U p) {
    U cx=p&65535,cy=p>>16;
    if(cx<40 || cx>=760) return 0;
    if(cy>=401 && cy<471) return 9;
    if(!playing && !failed && attempt<3 && cy>=300 && cy<378) return 1;
    return 0;
}
static void video_shutdown(void) {
    if(worker) { CloseHandle(worker); worker=0; }
}
static void finish(U h,const C *reason) {
    KillTimer(h,2);
    video_shutdown();
    playing=0;
    notice=reason;
    if(reason) { failed=1; add(reason); add(L"\r\n"); }
    checkpoint();
    if(io_error) { failed=1; notice=L"U 盘写入失败"; }
    InvalidateRect(h,0,0);
}
static void video_cancel(U h) {
    if(playing) finish(h,L"用户停止检测");
    DestroyWindow(h);
}
static void launch(U h) {
    add(stageNo==1?L"> Local interfaces\r\n":L"> Wireless interfaces\r\n");
    checkpoint();
    if(io_error) { finish(h,L"U 盘写入失败"); return; }
    started=GetTickCount();
    worker=CreateThread(0,0,inspect,current(),0,0);
    if(!worker) finish(h,L"无法启动检测线程");
    InvalidateRect(h,0,0);
}
static int video_click(U h,U key) {
    if(key==9) { video_cancel(h); return 1; }
    if(key==1 && !playing && !failed && attempt<3) {
        ++attempt;
        field(L"\r\n[Check ",attempt); add(L"]\r\n");
        Sample *s=current();
        s->ifErr=s->ipErr=s->wErr=NO_API;
        wifi=usable=localOnly=ipOnWifi=0;
        stageNo=playing=1;
        if(SetTimer(h,2,100,0)) launch(h);
        else finish(h,L"检测计时器失败");
    }
    return 0;
}
static void video_tick(U h) {
    if(!playing || !worker) return;
    U status=WaitForSingleObject(worker,0);
    if(status==258 && GetTickCount()-started<10000) return;
    if(status) {
        field(L"Wait status=",status); field(L" stage=",stageNo); add(L"\r\n");
        finish(h,status==258?L"检测超时":L"无法确认检测状态"); return;
    }
    video_shutdown();
    Sample *s=current();
    if(stageNo==1) {
        log_tables(s);
        stageNo=2;
        launch(h);
    } else {
        field(L"WZCEnumInterfaces status=",s->wErr);
        if(!s->wErr) field(L" count=",s->wireless);
        add(L"\r\n");
        finish(h,0);
    }
}
static void video_report(void) {
    field(L"\r\nChecks started: ",attempt);
    add(L"\r\nLocal inventory only, reachability not tested.");
}
