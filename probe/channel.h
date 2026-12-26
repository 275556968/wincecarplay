// Optional worker transport. Only a matching session can publish progress.
#define SESSION_MAGIC 0x43455637u
#define EXIT_BASE 0x6700u
#define LOG_CAP 4800
typedef struct {
    volatile U magic,clip,stop,step,outcome,count;
    volatile C log[LOG_CAP];
} Channel;
extern U CreateFileMappingW(U,void*,U,U,U,const C*);
extern Channel *MapViewOfFile(U,U,U,U,U);
extern U UnmapViewOfFile(void*);
static U mapping,map_error,view_error;
static Channel *channel;
static void disconnect(void) {
    if(channel) { UnmapViewOfFile(channel); channel=0; }
    if(mapping) { CloseHandle(mapping); mapping=0; }
}
static int connect_session(void) {
    mapping=CreateFileMappingW(0xffffffff,0,4,0,sizeof(Channel),L"CEProbe_Video_07_Single");
    map_error=GetLastError(); // Diagnostic only on success, may be stale.
    view_error=0;
    if(!mapping) return 0;
    channel=MapViewOfFile(mapping,2,0,0,sizeof(Channel));
    if(!channel) {
        view_error=GetLastError();
        disconnect(); return 0;
    }
    return 1;
}
static const C *clipname(U i) {
    switch(i) {
    case 0: return L"\\USB Disk\\CEVIDEO\\H264LOW.MP4";
    case 1: return L"\\USB Disk\\CEVIDEO\\H264FULL.MP4";
    case 2: return L"\\USB Disk\\CEVIDEO\\CHECK.AVI";
    case 3: return L"\\USB Disk\\CEVIDEO\\AVSYNC.MP4";
    default:return L"\\USB Disk\\CEVIDEO\\AVSYNC.WMV";
    }
}
