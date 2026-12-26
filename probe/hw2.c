/* HW2: offline inventory only. No code from inspected files is loaded. */
typedef unsigned int U;
typedef unsigned char B;
typedef unsigned short C;
#define BAD 0xffffffffu
#define COUNT(x) (sizeof(x)/sizeof((x)[0]))
#define HKLM 0x80000002u
#define HKCR 0x80000000u
extern U CreateFileW(const C*,U,U,void*,U,U,U), CloseHandle(U), GetLastError(void);
extern U GetFileSize(U,U*), SetFilePointer(U,int,int*,U), ReadFile(U,void*,U,U*,void*), WriteFile(U,const void*,U,U*,void*);
extern U GetModuleHandleW(const C*), MessageBoxW(U,const C*,const C*,U);
extern void *GetProcAddressW(U,const C*);
static U (*openKey)(U,const C*,U,U,U*),(*query)(U,const C*,U*,U*,void*,U*),(*closeKey)(U);
static C path[]=L"\\Storage Card\\HW200.TXT", buffer[32768];
static U used,overflow,offset;
static void put(C c){if(used<COUNT(buffer))buffer[used++]=c;else overflow=1;}
static void out(const C *s){while(*s)put(*s++);}
static void nl(void){put(13);put(10);}
static void num(U n){if(n>=10)num(n/10);put('0'+n%10);}
static void field(const C *k,U n){out(k);num(n);}
static void error(const C *k,U n){field(k,n);nl();}
static U create(void){
    for(U i=0;i<100;i++){
        path[COUNT(path)-7]='0'+i/10;path[COUNT(path)-6]='0'+i%10;
        U h=CreateFileW(path,0x40000000,0,0,1,0x80,0);
        if(h!=BAD&&h)return h;
        U e=GetLastError();if(e!=80&&e!=183)break;
    }
    return BAD;
}
/* Never truncate an existing report. Close the card handle after each stage. */
static U save(U h){
    if(h==BAD){
        h=CreateFileW(path,0x40000000,0,0,3,0x80,0);
        if(h==BAD||!h)return 0;
        if(SetFilePointer(h,0,0,2)!=offset){CloseHandle(h);return 0;}
    }
    U n=0,ok=!overflow&&WriteFile(h,buffer,used*2,&n,0)&&n==used*2;
    if(!CloseHandle(h))ok=0;
    used=0;offset+=n;return ok;
}
static void value(U k,const C *name){
    C s[261];U type=0,n=520,rc=query(k,name,0,&type,s,&n);
    out(*name?name:L"default");put('=');
    if(rc)field(L"ERR:",rc);
    else if((type==1||type==2)&&n<=520&&!(n&1)){
        s[n/2]=0;for(U i=0;s[i];i++)put(s[i]<32?' ':s[i]);
    }else field(L"type:",type);
    nl();
}
static U key(U root,const C *name){
    U k=0,rc=openKey(root,name,0,0,&k);out(name);field(L" rc=",rc);nl();return rc?0:k;
}
static void platform(void){
    U core=GetModuleHandleW(L"coredll.dll");
    openKey=GetProcAddressW(core,L"RegOpenKeyExW");query=GetProcAddressW(core,L"RegQueryValueExW");closeKey=GetProcAddressW(core,L"RegCloseKey");
    U (*spi)(U,U,void*,U)=GetProcAddressW(core,L"SystemParametersInfoW");
    if(spi){
        /* CE SPI_GETPLATFORMTYPE and SPI_GETOEMINFO, never request a device ID. */
        static const U actions[]={257,258,262};
        for(U i=0;i<COUNT(actions);i++){
            U action=actions[i];
            C name[128];name[0]=0;field(L"SPI ",action);
            if(spi(action,COUNT(name),name,0)){name[127]=0;put(' ');out(name);nl();}
            else error(L" err=",GetLastError());
        }
    }else{out(L"SPI_UNAVAILABLE");nl();}
    if(!openKey||!query||!closeKey){openKey=0;out(L"REG_UNAVAILABLE");nl();return;}
    U k=key(HKLM,L"Hardware\\Description\\System\\CentralProcessor\\0");
    if(k){value(k,L"ProcessorNameString");value(k,L"Identifier");value(k,L"VendorIdentifier");closeKey(k);}
    k=key(HKLM,L"System\\Platform");
    if(k){value(k,L"Manufacturer");value(k,L"Name");value(k,L"Model");closeKey(k);}
}
static const C *const filters[]={
#include "hw2_filters.inc"
};
static void filter(U i){
    field(L"FILTER ",i);put(' ');out(filters[i]);nl();
    static C alias[48]=L"Filter\\";
    /* Replace the fixed CLSID prefix; read both registrations independently. */
    for(U j=0;j<39;j++)alias[7+j]=filters[i][6+j];
    U k=key(HKCR,alias);
    if(k){value(k,L"");value(k,L"FriendlyName");closeKey(k);}
    k=key(HKCR,filters[i]);if(!k)return;
    value(k,L"");value(k,L"FriendlyName");
    U server=key(k,L"InprocServer32");if(server){value(server,L"");closeKey(server);}
    closeKey(k);
}
/* Small bounded PE32 reader. File offsets only, no ROM mapping or driver calls. */
static B image[524288];static U size,sections,table;
static U valid(U pos,U n){return pos<=size&&n<=size-pos;}
static U u16(U p){return image[p]|((U)image[p+1]<<8);}
static U u32(U p){return u16(p)|(u16(p+2)<<16);}
static U locate(U rva,U n){
    for(U i=0;i<sections;i++){
        U s=table+40*i,va=u32(s+12),raw=u32(s+20),len=u32(s+16);
        if(rva>=va&&rva-va<len&&n<=len-(rva-va)&&valid(raw,len))return raw+(rva-va);
    }
    return BAD;
}
static U symbol(U rva){
    U p=locate(rva,1);if(p==BAD)return 0;
    U n=0;while(n<128&&valid(p,n+1)&&image[p+n]>=33&&image[p+n]<=126)n++;
    if(!n||n==128||locate(rva,n+1)!=p||image[p+n])return 0;
    for(U i=0;i<n;i++)put(image[p+i]);return 1;
}
static U pe(void){
    if(!valid(0,64)||u16(0)!=0x5a4d)return 0;
    U h=u32(60);if(!valid(h,24)||u32(h)!=0x4550)return 0;
    U opt=h+24,len=u16(h+20);sections=u16(h+6);table=opt+len;
    if(len<112||!valid(opt,len)||u16(opt)!=0x10b||u32(opt+92)<2||!sections||sections>96||!valid(table,40*sections))return 0;
    field(L"machine=",u16(h+4));field(L" timestamp=",u32(h+8));nl();
    U imp=u32(opt+104),exp=u32(opt+96);
    if(imp){
        U count=u32(opt+108)/20;
        for(U i=0;i<count;i++){
            if(i>=64){out(L"IMPORT_LIMIT");nl();break;}
            if(imp>BAD-i*20)return 0;
            U p=locate(imp+i*20,20);if(p==BAD)return 0;
            U name=u32(p+12);if(!name)break;
            out(L"IMPORT ");if(!symbol(name))return 0;nl();
        }
    }
    if(!exp){out(L"NO_EXPORT_DIRECTORY");nl();return 1;}
    U e=locate(exp,40);if(e==BAD)return 0;
    U n=u32(e+24);field(L"exports=",u32(e+20));field(L" named=",n);nl();
    if(n>160){out(L"EXPORT_LIMIT");nl();n=160;}
    if(!n)return 1;
    U a=locate(u32(e+32),n*4);if(a==BAD)return 0;
    for(U i=0;i<n;i++){out(L"EXPORT ");if(!symbol(u32(a+4*i)))return 0;nl();}
    return 1;
}
static void inspect(const C *name){
    out(L"FILE ");out(name);nl();
    U h=CreateFileW(name,0x80000000,3,0,3,0,0);
    if(!h||h==BAD){error(L"OPEN_ERROR ",GetLastError());return;}
    U high=0,n=0;size=GetFileSize(h,&high);field(L"bytes=",size);nl();
    if(high||size>sizeof(image)||!size){out(L"SIZE_UNAVAILABLE_OR_LIMIT");nl();}
    else if(!ReadFile(h,image,size,&n,0))error(L"READ_ERROR ",GetLastError());
    else if(n!=size)error(L"SHORT_READ ",n);
    else if(!pe()){nl();out(L"UNSUPPORTED_OR_INVALID_PE");nl();}
    CloseHandle(h);
}
static U run(void){
    U h=create();if(h==BAD)return 0;
    put(0xfeff);out(L"HW2 STATIC 1 | High/CABAC unknown");nl();platform();
    if(!save(h))return 0;
    if(openKey){
        for(U i=0;i<COUNT(filters);i++){
            filter(i);if((i+1)%6==0&&!save(BAD))return 0;
        }
        if(used&&!save(BAD))return 0;
    }
    static const C *const files[]={L"\\Windows\\pvr_mved1.dll",L"\\Windows\\VideoProcessNew.dll",L"\\StaticStore\\I9\\Filters\\h264decdll.dll",L"\\StaticStore\\I9\\Filters\\voH264Dec.dll"};
    for(U i=0;i<COUNT(files);i++){inspect(files[i]);if(!save(BAD))return 0;}
    field(L"END filters_attempted=",openKey?COUNT(filters):0);field(L" files_attempted=",COUNT(files));nl();return save(BAD);
}
void entry(void){
    if(run())MessageBoxW(0,path,L"HW2 采集结束，报告已保存",0);
    else MessageBoxW(0,L"报告未完成。请保留已有文件，检查 SD 卡空间和写保护。",L"HW2 写入失败",0);
}
