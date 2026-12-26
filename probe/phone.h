// Only the temporary process includes this code. No USB file access between baseline
// and the user's explicit request to save after reinserting the original drive.
#ifndef LIVE12
#include "iptables.h"
#endif
typedef U (*OpenKey)(U,const C*,U,U,U*);
typedef U (*ReadValue)(U,const C*,U*,U*,void*,U*);
typedef U (*EnumKey)(U,U,C*,U*,U*,C*,U*,void*);
typedef U (*CloseKey)(U);
static OpenKey open_key;
static ReadValue read_value;
static EnumKey enum_key;
static CloseKey close_key;
typedef struct { U id,usb,mass; C name[12],group[42]; } Device;
typedef struct { U count,mass; Device list[160]; } Devices;
static Devices initial,empty;
#ifndef LIVE12
static Devices now;
static Interfaces links;
static Addresses ips;
static U base_idx[32],base_count,base_ip[64],base_ips,base_links_ok,base_ips_ok;
static U playing,phase,started,samples,added,added_link,added_ip,unknown,choice;
static const C pattern[]=USB L"US00.TXT";
static C dest[sizeof(pattern)/sizeof(C)];
static const C *note;
enum { REMOVE, INSERT, CHECKING, OBSERVE, RETURN_DISK, SAVED };
#endif
static int prefix(const C *s,const C *pre) {
    while(*pre) {
        C c=*s++;
        if(c>='a' && c<='z') c-=32;
        if(c!=*pre++) return 0;
    }
    return 1;
}
static void read_text(U key,const C *name,C *v,U cap) {
    U bytes=cap*2,type=0;
    if(read_value(key,name,0,&type,v,&bytes) || type!=1 || bytes>cap*2 || (bytes&1)) { v[0]=0; return; }
    v[bytes/2<cap?bytes/2:cap-1]=0;
}
static U hash_text(U h,const C *v) {
    while(*v) h=(h^*v++)*16777619u;
    return h;
}
static void read_device(U child,Device *dev) {
    C key[256],name[32];
    read_text(child,L"Key",key,256);
    read_text(child,L"Name",name,32);
    dev->id=hash_text(hash_text(2166136261u,key),name);
    dev->name[0]=dev->group[0]=0;
    const C *k=key;
    if(*k=='\\') ++k;
    dev->usb=prefix(k,L"DRIVERS\\USB\\");
    dev->mass=prefix(k,L"DRIVERS\\USB\\CLIENTDRIVERS\\MASS_STORAGE_CLASS");
    // Only standard port names and the driver class, never USB serial numbers.
    U i=0;
    while(i<10 && ((name[i]>='A' && name[i]<='Z') || (name[i]>='0' && name[i]<='9'))) i++;
    if(i && name[i]==':' && !name[i+1]) {
        for(U j=0;j<=i;j++) dev->name[j]=name[j];
        dev->name[i+1]=0;
    }
    if(prefix(k,L"DRIVERS\\USB\\CLIENTDRIVERS\\")) {
        k+=sizeof(L"DRIVERS\\USB\\CLIENTDRIVERS\\")/2-1;
        for(i=0;i<40 && k[i] && k[i]!='\\';i++) dev->group[i]=k[i]>=32?k[i]:'?';
        dev->group[i]=0;
    }
}
static U inventory(Devices *out) {
    U root,err=open_key(0x80000002,L"Drivers\\Active",0,0,&root);
    out->count=out->mass=0;
    if(err) return err;
    for(U i=0;i<160;i++) {
        C sub[64]; U n=64,child;
        err=enum_key(root,i,sub,&n,0,0,0,0);
        if(err==259) { err=0; break; }
        if(err || n>=64) { if(!err) err=234; break; }
        sub[n]=0;
        err=open_key(root,sub,0,0,&child);
        if(err) break;
        Device *dev=&out->list[out->count++];
        read_device(child,dev); close_key(child);
        out->mass+=dev->mass;
    }
    close_key(root);
    if(err) return err;
    return out->count && out->count<160?0:234;
}
#ifndef NEXT681
static void log_device(const Device *d) {
    add(d->usb?L" USB ":L" Other "); add(d->name);
    if(d->group[0]) { put(' '); add(d->group); }
    add(L"\r\n");
}
#endif
#ifndef LIVE12
static U has_device(const Devices *set,U id) {
    for(U i=0;i<set->count;i++) if(set->list[i].id==id) return 1;
    return 0;
}
static int contains(const U *items,U count,U n) {
    for(U i=0;i<count;i++) if(items[i]==n) return 1;
    return 0;
}
static void network(U baseline) {
    U (*load)(const C*)=find(L"LoadLibraryW");
    U (*free_lib)(U)=find(L"FreeLibrary");
    U lib=load && free_lib?load(L"\\Windows\\iphlpapi.dll"):0;
    U le=read_table(lib,L"GetIfTable",&links.n,sizeof(links),sizeof(Interface),32);
    U ie=read_table(lib,L"GetIpAddrTable",&ips.n,sizeof(ips),sizeof(Address),64);
    if(lib) free_lib(lib);
    if(le || ie) unknown=1;
    field(L"IfTable status=",le); field(L" IpTable status=",ie); add(L"\r\n");
    if(!le) for(U i=0;i<links.n;i++) {
        Interface *r=links.row+i;
        field(L" interface=",r->idx); field(L" type=",r->type); field(L" oper=",r->oper); add(L"\r\n");
        if(r->type==24) continue;
        if(baseline) base_idx[base_count++]=r->idx;
        else if(base_links_ok && !contains(base_idx,base_count,r->idx)) added_link=1;
    }
    if(!ie) for(U i=0;i<ips.n;i++) {
        Address *r=ips.row+i;
        U a=r->addr&255,b=(r->addr>>8)&255;
        if(!a || a>=224 || a==127 || (a==169 && b==254) || (r->flags&0x48)) continue;
        field(L" IPv4 candidate on interface=",r->idx); add(L"\r\n");
        if(baseline) base_ip[base_ips++]=r->addr;
        else if(base_ips_ok && !contains(base_ip,base_ips,r->addr)) added_ip=1;
    }
    if(baseline) { base_links_ok=!le; base_ips_ok=!ie; }
}
static int initial_scan(void) {
    open_key=find(L"RegOpenKeyExW"); enum_key=find(L"RegEnumKeyExW");
    read_value=find(L"RegQueryValueExW"); close_key=find(L"RegCloseKey");
    if(!open_key || !enum_key || !read_value || !close_key) return 0;
    if(inventory(&initial) || !initial.mass) return 0;
    put(0xfeff); add(L"CEProbe 1.0 ARM\r\nEXE: " TEMP_EXE L"\r\nLauncher exited; USB marker confirmed\r\n");
    field(L"Initial active=",initial.count); field(L" mass=",initial.mass); add(L"\r\n");
    for(U i=0;i<initial.count;i++) if(initial.list[i].usb) log_device(initial.list+i);
    return 1;
}
static void capture(void) {
    U err=inventory(&now);
    field(L"\r\n[Phone ms=",GetTickCount()-started); add(L"]\r\n");
    field(L"Active status=",err); field(L" count=",now.count); field(L" mass=",now.mass); add(L"\r\n");
    if(err || now.mass) unknown=1;
    else {
        U diff=0;
        for(U i=0;i<now.count;i++) {
            Device *d=now.list+i;
            if(!has_device(&empty,d->id)) {
                if(diff++<12) log_device(d);
                if(d->usb) added=1;
            }
        }
        field(L"Added active entries=",diff); add(L"\r\n");
    }
    network(0);
    samples++;
}
static const C *observed(U n) {
    return n==1?L"仅充电":n==2?L"信任提示":n==3?L"车机提示":L"其他";
}
static const C *verdict(void) {
    if(added_ip) return L"出现新网络地址";
    if(added_link) return L"出现新网络接口";
    if(added) return L"出现新 USB 驱动";
    return unknown?L"检测不完整":L"未见新 USB 驱动或网络接口";
}
static void summarize(void) {
    field(L"\r\n[Summary]\r\nSamples=",samples);
    field(L" newUSB=",added); field(L" newInterface=",added_link); field(L" newIPv4=",added_ip);
    field(L" incomplete=",unknown); add(L"\r\nObserved: "); add(observed(choice));
    add(L"\r\nNo pairing or data transfer tested.\r\n[END]\r\n");
}
#endif
static void save_usb(void) {
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    if(!our_drive()) { note=L"未识别测试 SD 卡，请检查 CP10.ID"; return; }
#else
    if(!our_drive()) { note=L"没读到原 U 盘，等几秒再点保存"; return; }
#endif
    for(U i=0;i<sizeof(pattern)/sizeof(C);i++) dest[i]=pattern[i];
    U pos=sizeof(USB)/2-1;
    for(U a=0;a<=9;a++) for(U b=a?0:1;b<=9;b++) {
        dest[pos+2]='0'+a; dest[pos+3]='0'+b;
        U fd=CreateFileW(dest,0x40000000,0,0,1,0x80,0);
        if(fd==BAD) {
            U err=GetLastError();
            if(err==80 || err==183) continue;
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
            note=L"无法创建报告，请检查 SD 卡写保护或空间"; return;
#else
            note=L"无法创建报告，请检查原 U 盘"; return;
#endif
        }
        U n=0,ok=WriteFile(fd,report,2*len,&n,0) && n==2*len;
        U (*flush)(U)=find(L"FlushFileBuffers");
        if(flush && !flush(fd)) ok=0;
        if(!CloseHandle(fd) || !ok) { note=L"写入未确认，请重试或拍照"; return; }
        if(!matches(dest,(const unsigned char*)report,2*len)) { note=L"报告回读失败，请重试或拍照"; return; }
        phase=SAVED; note=0; return;
    }
    note=L"报告编号已满，请拍照";
}
#ifndef LIVE12
static void paint(U dc) {
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    fill(dc,38,23,44,61,AQUA);
    text(dc,48,10,286,76,BRIGHT,big,L"CEProbe  1.0");
    text(dc,330,12,765,72,DIM,small,L"iPhone    /    USB 识别测试");
    const C *title=0,*hint=0,*action=0;
    switch(phase) {
    case REMOVE: title=L"现在可拔 U 盘"; hint=L"临时程序已接管。拔盘后先不要插手机。"; action=L"已拔 U 盘，检查空接口"; break;
    case INSERT: title=L"请接入 iPhone"; hint=L"保持解锁。信任或安装驱动提示请取消。"; action=L"已接手机，开始检测"; break;
    case CHECKING: title=L"检测中，请保持连接"; hint=L"约 12 秒。出现提示请记下内容。"; break;
    case OBSERVE: title=verdict(); hint=L"请选择手机或车机上的实际反应"; break;
    case RETURN_DISK: title=L"拔下手机，插回原 U 盘"; hint=verdict(); action=L"已插回 U 盘，保存报告"; break;
    default: title=L"报告已保存并核对"; hint=dest+sizeof(USB)/2-1; break;
    }
    text(dc,18,87,782,161,AQUA,big,title);
    text(dc,16,164,784,212,BRIGHT,small,hint);
    if(note) text(dc,12,214,788,265,GOLD,small,note);
    if(phase==OBSERVE) for(int i=0;i<4;i++) {
        int left=39+182*i;
        fill(dc,left,278,left+175,368,PANEL);
        text(dc,left,278,left+175,368,AQUA,small,observed(i+1));
    }
    if(action) {
        fill(dc,40,278,760,368,AQUA);
        text(dc,40,278,760,368,BG,big,action);
    }
    if(phase==SAVED) text(dc,18,260,782,339,GOLD,small,verdict());
    if(phase==CHECKING) {
        fill(dc,120,292,680,306,PANEL);
        fill(dc,120,292,120+140*samples,306,AQUA);
    }
    fill(dc,40,402,760,469,PANEL);
    text(dc,40,402,760,469,BRIGHT,small,phase==SAVED?L"退出    EXIT":L"放弃本次测试并退出");
}
static U hit(U p) {
    U x0=p&65535,y0=p>>16;
    if(x0<40 || x0>=760) return 0;
    if(y0>=402 && y0<469) return 9;
    if(y0<278 || y0>=368) return 0;
    if(phase==OBSERVE) {
        for(U i=0;i<4;i++) if(x0>=39+i*182 && x0<214+i*182) return i+2;
        return 0;
    }
    return phase==REMOVE || phase==INSERT || phase==RETURN_DISK ? phase+10:0;
}
static void video_shutdown(void) {}
static void video_report(void) {}
static void video_cancel(U h) {
    if(phase!=SAVED && MessageBoxW(h,L"还未保存报告。确定放弃本次检测？",CAP,0x40001)!=1) return;
    if(playing) KillTimer(h,2);
    playing=0; DestroyWindow(h);
}
static int video_click(U h,U key) {
    if(key==9) { video_cancel(h); return 1; }
    if(!key) return 0;
    note=0;
    if(phase==REMOVE && key==10) {
        U err=inventory(&empty);
        if(err || empty.mass) note=L"请先拔盘，等待几秒后再点一次";
        else {
            field(L"\r\n[Empty]\r\nActive=",empty.count); add(L" mass=0\r\n");
            network(1); phase=INSERT;
        }
    } else if(phase==INSERT && key==11) {
        if(!SetTimer(h,2,500,0)) { note=L"无法启动计时器"; return 0; }
        phase=CHECKING; playing=1; started=GetTickCount(); capture();
    } else if(phase==OBSERVE && key>=2 && key<=5) {
        choice=key-1; summarize(); phase=RETURN_DISK;
    } else if(phase==RETURN_DISK && key==10+RETURN_DISK) save_usb();
    return 0;
}
static void video_tick(U h) {
    static const U at_ms[]={0,2000,6000,12000};
    if(!playing || phase!=CHECKING || samples>=4 || GetTickCount()-started<at_ms[samples]) return;
    capture();
    if(samples==4) { KillTimer(h,2); playing=0; phase=OBSERVE; }
    InvalidateRect(h,0,0);
}
#endif
