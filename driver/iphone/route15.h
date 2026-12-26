// Only the temporary user process checks the network stack. No driver load,
// address collection, binding or network packets. Do this before unplugging USB.
static void check_file15(const C *name) {
    U (*attributes)(const C*)=find(L"GetFileAttributesW");
    add(name);
    if(!attributes) add(L" API unavailable");
    else {
        U attr=attributes(name);
        if(attr==BAD) { U error=GetLastError(); field(L" error=",error); }
        else field(L" file=",!(attr&16));
    }
    add(L"\r\n");
}
static void check_rule15(const C *key) {
    U handle;
    U err=ropen(0x80000002,key,0,0,&handle);
    add(key); field(L" open=",err);
    if(!err) rclose(handle);
    add(L"\r\n");
}
static void ipv6_15(void) {
    U (*load)(const C*)=find(L"LoadLibraryW");
    U (*unload)(U)=find(L"FreeLibrary");
    if(!load || !unload) { add(L"Winsock loader unavailable\r\n"); return; }
    U lib=load(L"\\Windows\\ws2.dll");
    if(!lib) { U err=GetLastError(); field(L"ws2 load error=",err); add(L"\r\n"); return; }
    U (*startup)(W,void*)=GetProcAddressW(lib,L"WSAStartup");
    U (*cleanup)(void)=GetProcAddressW(lib,L"WSACleanup");
    U (*socket_fn)(U,U,U)=GetProcAddressW(lib,L"socket");
    U (*close_fn)(U)=GetProcAddressW(lib,L"closesocket");
    U (*error_fn)(void)=GetProcAddressW(lib,L"WSAGetLastError");
    if(startup && cleanup && socket_fn && close_fn && error_fn) {
        U buf[256];
        U rc=startup(0x0202,buf);
        field(L"WSAStartup=",rc);
        if(!rc) {
            U sock=socket_fn(23,2,17); // AF_INET6 / SOCK_DGRAM / IPPROTO_UDP
            if(sock==BAD) { U err=error_fn(); field(L" ipv6SocketError=",err); }
            else { U closed=close_fn(sock); field(L" ipv6Socket=1 close=",closed); }
            field(L" cleanup=",cleanup());
        }
    } else add(L"Winsock exports incomplete");
    unload(lib); add(L"\r\n");
}
static void host15(void) {
    add(L"[Local NCM indicators, decimal values]\r\n");
    check_file15(L"\\Windows\\usbcdcncm.dll");
    check_file15(L"\\Windows\\UsbCdcDriver.dll");
    check_file15(L"\\Windows\\tcpip6.dll");
    check_rule15(LOAD12 L"\\Default\\Default\\2_13_0");
    check_rule15(LOAD12 L"\\Default\\0_0_0\\2_13_0");
    check_rule15(LOAD12 L"\\65535_65535\\0_0_0\\2_13_0");
    check_rule15(LOAD12 L"\\1452\\0_0_0\\2_13_0");
    check_rule15(L"Drivers\\USB\\ClientDrivers\\USBCDCNCM");
    check_rule15(L"Comm\\USBCDCNCM");
    ipv6_15();
#ifdef PUBLIC40
    add(L"[Local crypto indicators, presence only]\r\n");
    field(L"coreAcquire=",!!find(L"CryptAcquireContextW"));
    field(L" coreRelease=",!!find(L"CryptReleaseContext"));
    field(L" coreRandom=",!!find(L"CryptGenRandom"));
    field(L" coreProtect=",!!find(L"CryptProtectData"));
    field(L" coreUnprotect=",!!find(L"CryptUnprotectData"));
    add(L"\r\n");
    check_file15(L"\\Windows\\crypt32.dll");
    check_file15(L"\\Windows\\schannel.dll");
    check_file15(L"\\Windows\\secur32.dll");
#endif
}
static U mux15,ncm15,ipheth15;
static void interfaces15(void) {
    field(L"headerLen=",snap->headerLen); field(L" headerType=",snap->headerType);
    field(L" profileMatch=",snap->profile); field(L" lookup=",snap->lookup); add(L"\r\n");
    U valid=0;
    for(U j=0;j<8;j++) {
        const Function13 *i=&snap->functions[j];
        if(!i->result) continue;
        field(L"queryIF=",j); field(L" alt=0 result=",i->result);
        field(L" bytes=",i->bytes);
        if(i->result==1 && i->number==j && i->alternate==0) {
            valid++;
            field(L" class=",i->cls); field(L" sub=",i->sub);
            field(L" proto=",i->protocol); field(L" endpoints=",i->endpoints);
            if(i->cls==255 && i->sub==254 && i->protocol==2) mux15=1;
            if(i->cls==2 && i->sub==13 && i->protocol==0) ncm15=1;
            if(i->cls==255 && i->sub==253 && i->protocol==1) ipheth15=1;
        }
        add(L"\r\n");
    }
    field(L"allDefaultIF=",snap->lookup && valid && valid==snap->interfaces);
    field(L" mux=",mux15); field(L" ncm=",ncm15); field(L" ipheth=",ipheth15);
    add(L"\r\n");
}

