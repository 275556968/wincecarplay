// TEST.EXE: native WinCE popup. Never hooks the shell or changes display/audio settings.
typedef int (*Proc)(U,U,U,U);
typedef struct { U style; Proc proc; int cls,win; U module,icon,cursor,bg; const C *menu,*name; } Class;
typedef struct { int x,y,r,b; } Rect;
typedef struct { int height,width,rotation,orientation,weight; unsigned char options[8]; C face[32]; } Font;
_Static_assert(sizeof(Class)==40 && sizeof(Font)==92,"Win32 ARM");
extern U GetModuleHandleW(const C*);
extern void *GetProcAddressW(U,const C*);
extern U RegisterClassW(Class*);
extern U CreateWindowExW(U,const C*,const C*,U,int,int,int,int,U,U,U,void*);
extern int DefWindowProcW(U,U,U,U);
extern U ShowWindow(U,U), UpdateWindow(U), DestroyWindow(U), InvalidateRect(U,Rect*,U);
extern U SetTimer(U,U,U,void*), KillTimer(U,U), GetTickCount(void);
extern int GetMessageW(void*,U,U,U);
extern int DispatchMessageW(void*);
extern void PostQuitMessage(int);
extern U BeginPaint(U,void*), EndPaint(U,void*), GetDC(U), ReleaseDC(U,U);
extern U CreateFontIndirectW(Font*), CreateSolidBrush(U), DeleteObject(U), SelectObject(U,U);
extern int DrawTextW(U,const C*,int,Rect*,U), FillRect(U,Rect*,U);
extern U SetBkMode(U,U), SetTextColor(U,U);
extern U CreateCompatibleDC(U), CreateCompatibleBitmap(U,int,int), DeleteDC(U);
extern U BitBlt(U,int,int,int,int,U,int,int,U);

static U big,small,pressed,taps,x,y,timedout;
#if !defined(AUDIO) && !defined(VIDEO)
static U frames,ms,graphics,sound,heard;
#endif
static U points[32];
static Class wc;
static Font lf;
static const C title[]=L"CEProbe03";
static const C *problem;
#define RGB(r,g,b) ((r)|((g)<<8)|((b)<<16))
#define BG RGB(14,22,32)
#define PANEL RGB(30,45,61)
#define BRIGHT RGB(239,246,251)
#define DIM RGB(173,193,213)
#define AQUA RGB(91,229,192)
#define GOLD RGB(255,201,119)
static void fill(U dc,int l,int t,int r,int b,U color) {
    Rect box={l,t,r,b};
    U brush=CreateSolidBrush(color);
    if(brush) { FillRect(dc,&box,brush); DeleteObject(brush); }
}
static void text(U dc,int l,int t,int r,int b,U color,U font,const C *s) {
    Rect box={l,t,r,b};
    U old=font?SelectObject(dc,font):0;
    SetTextColor(dc,color);
    DrawTextW(dc,s,-1,&box,0x825); // single line, centered
    if(old) SelectObject(dc,old);
}
#ifdef LIVE12
#include "../driver/iphone/screen12.h"
#elif defined(USB_CHILD)
#include "phone.h"
#elif defined(NET)
#include "network.h"
#elif defined(FRAME)
#include "frame.h"
#elif defined(VIDEO)
#include "video.h"
#elif defined(AUDIO)
#include "audio.h"
#else
// Temporarily append display text to the existing log, then rewind.
static void paint(U dc) {
    U start=len;
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    fill(dc,40,29,46,63,AQUA);
    text(dc,53,16,245,74,BRIGHT,big,L"CEProbe  0.3");
    text(dc,250,16,470,74,DIM,small,L"A4L    /    800 x 480");
    field(L"Touch ",taps); field(L"    X ",x); field(L"   Y ",y); report[len]=0;
    text(dc,470,16,780,74,AQUA,small,report+start); len=start;
    fill(dc,40,91,390,236,PANEL);
    fill(dc,406,91,760,236,PANEL);
    fill(dc,40,91,390,96,graphics==3?GOLD:AQUA);
    fill(dc,406,91,760,96,GOLD);
    text(dc,40,106,390,170,BRIGHT,big,L"1  画面测试  GDI");
    if(!graphics) add(L"800 x 480   /   BitBlt");
    else if(graphics==3) add(L"BitBlt failed");
    else { number(frames); field(L" copies  /  ",ms); add(L" ms"); }
    report[len]=0; text(dc,40,165,390,221,AQUA,small,report+start); len=start;
    text(dc,406,106,760,170,BRIGHT,big,L"2  试听  TONE");
    text(dc,406,165,760,221,GOLD,small,!sound?L"低音量短音   /   0.3 s":
         sound==1?L"听到了吗?   /   Heard it?":L"Audio API failed");
    fill(dc,40,254,390,341,heard==1?AQUA:PANEL);
    fill(dc,406,254,760,341,heard==2?GOLD:PANEL);
    text(dc,40,254,390,341,heard==1?BG:sound?BRIGHT:DIM,big,L"听到了   YES");
    text(dc,406,254,760,341,heard==2?BG:sound?BRIGHT:DIM,big,L"没听到   NO");
    fill(dc,40,364,760,449,AQUA);
    text(dc,40,364,760,449,BG,big,L"3  保存并退出    SAVE & EXIT");
}
static void bench(U h) {
    frames=ms=0; graphics=3;
    U dc=GetDC(h);
    if(!dc) return;
    U mem=CreateCompatibleDC(dc);
    U bitmap=mem?CreateCompatibleBitmap(dc,800,480):0;
    U old=bitmap?SelectObject(mem,bitmap):0;
    if(old && old!=0xffffffff) {
        paint(mem);
        U t=GetTickCount();
        // A bounded copy test, no flashing, no decoder and no persistent drawing loop.
        while(frames<48) {
            if(!BitBlt(dc,0,0,800,480,mem,0,0,0x00cc0020)) break;
            frames++; ms=GetTickCount()-t;
            if(ms>=850 || frames==48) { graphics=1; break; }
        }
        SelectObject(mem,old);
    }
    if(bitmap) DeleteObject(bitmap);
    if(mem) DeleteDC(mem);
    ReleaseDC(h,dc);
}
#define SAMPLES 6615
static U wav[11+(SAMPLES+1)/2];
static void tone(void) {
    heard=0; sound=2;
    U core=GetModuleHandleW(L"coredll.dll");
    if(!core) return;
    U (*play)(const void*,U,U)=GetProcAddressW(core,L"PlaySoundW");
    if(!play) return;
    // 300 ms of PCM16 mono at 22050 Hz, low level triangle with a gentle ramp.
    wav[0]=0x46464952; wav[1]=36+2*SAMPLES; wav[2]=0x45564157;
    wav[3]=0x20746d66; wav[4]=16; wav[5]=0x10001; wav[6]=22050;
    wav[7]=44100; wav[8]=0x100002; wav[9]=0x61746164; wav[10]=2*SAMPLES;
    for(int i=0;i<SAMPLES;i++) {
        int p=i&31;
        int value=((p<16?p:32-p)-8)*128;
        int edge=i<SAMPLES-1-i?i:SAMPLES-1-i;
        if(edge<512) value=(value*edge)>>9;
        if(i&1) wav[11+(i>>1)]|=(U)value<<16;
        else wav[11+(i>>1)]=(W)value;
    }
    // Synchronous memory WAV, no default sound, do not stop an active sound.
    if(play(wav,0,0x16)) sound=1;
}
static U hit(U packed) {
    U cx=packed&65535,cy=packed>>16;
    if(cx<40 || cx>=760) return 0;
    if(cy>=364 && cy<449) return 5;
    if(cx>=390 && cx<406) return 0;
    if(cy>=91 && cy<236) return cx<390?1:2;
    if(cy>=254 && cy<341) return cx<390?3:4;
    return 0;
}
#endif
static int window(U h,U msg,U w,U l) {
    if(msg==15) {
        U ps[32]; U dc=BeginPaint(h,ps);
#ifdef NEXT681
        if(dc) {
#ifdef NEXT683
            ui681.h=h;
            ui681_paint(dc);
#else
            if(vid680_active())ui681_paint(dc);else paint(dc);
#endif
            EndPaint(h,ps);
        }
#elif defined(NEXT680)
        if(dc) { if(!vid680_active()) paint(dc); EndPaint(h,ps); }
#else
        if(dc) { paint(dc); EndPaint(h,ps); }
#endif
        return 0;
    }
    if(msg==20) return 1;
#if defined(PAIR46) && !defined(NEXT684)
    if((msg==0x201 || msg==0x202 || msg==16 || msg==0x100) && phase==PREPARE46) return 0;
#endif
#ifdef NEXT681
    if(ui681_input(h,msg,w,l))return 0;
#endif
    if(msg==0x201) { pressed=hit(l); return 0; }
    if(msg==0x202) {
        U key=hit(l);
        x=l&65535; y=l>>16;
        if(taps<32) points[taps]=l;
        taps++;
        if(key!=pressed) key=0;
        pressed=0;
#ifdef VIDEO
        if(video_click(h,key)) return 0;
#elif defined(AUDIO)
        if(!worker && key==9) { DestroyWindow(h); return 0; }
        if(!worker) audio_click(h,key);
#else
        if(key==5) { DestroyWindow(h); return 0; }
        if(key==1) bench(h);
        if(key==2) tone();
        if(sound && (key==3 || key==4)) heard=key-2;
#endif
#ifdef NEXT680
        if(!vid680_active()) InvalidateRect(h,0,0);
#else
        InvalidateRect(h,0,0);
#endif
        return 0;
    }
#ifdef VIDEO
    if(msg==0x113 && w==2) { video_tick(h); return 0; }
#ifdef NEXT683
    if(msg==0x113 && w==3) { ui681_poll(h); return 0; }
#if defined(NEXT692) && !defined(NEXT694)
    if(msg==0x8001u) { ui681_poll(h); return 0; }
#endif
    if(msg==0x113 && w==1) return 0; /* Keep Home/Settings/permanent CarPlay alive. */
    if(msg==0x100 && w==27 && playing && vid680_active()) { ui683_toggle_menu(h); return 0; }
#elif defined(NEXT681)
    if(msg==0x113 && w==3) { ui681_poll(h); return 0; }
#elif defined(NEXT680)
    if(msg==0x113 && w==3) { vid680_poll(h); return 0; }
#elif defined(NEXT679)
    if(msg==0x113 && w==3) { vid679_poll(h); return 0; }
#endif
    if(msg==0x113 && w==1 && playing) return 0;
#ifdef WAIT23
    if((msg==16 || (msg==0x100 && w==27)) && playing) { tick20(h,msg==16?2:3); return 0; }
#else
    if((msg==16 || (msg==0x100 && w==27)) && playing) { video_cancel(h); return 0; }
#endif
#elif defined(AUDIO)
    if(msg==0x113 && w==2) { audio_poll(h); return 0; }
    if(worker && (msg==16 || msg==0x100 || msg==0x113)) return 0;
#endif
    if(msg==0x113 && w==1) { timedout=1; DestroyWindow(h); return 0; }
    if(msg==16 || (msg==0x100 && w==27)) { DestroyWindow(h); return 0; }
    if(msg==2) { KillTimer(h,1); PostQuitMessage(0); return 0; }
    return DefWindowProcW(h,msg,w,l);
}
static void run_ui(void) {
    if(GetSystemMetrics(0)!=800 || GetSystemMetrics(1)!=480) {
        add(L"Unsupported display\r\n"); return;
    }
#ifdef AUDIO
    if(!load_clip()) { add(L"STEREO.WAV missing or invalid\r\n"); problem=L"Check STEREO.WAV"; return; }
#endif
    wc.proc=window; wc.module=GetModuleHandleW(0); wc.name=title;
    if(!RegisterClassW(&wc)) { field(L"Register error ",GetLastError()); return; }
    U h=CreateWindowExW(0,title,title,0x80000000,0,0,800,480,0,0,wc.module,0);
    if(!h) { field(L"Window error ",GetLastError()); return; }
    lf.height=-28; lf.weight=600; lf.options[3]=1;
    big=CreateFontIndirectW(&lf);
    lf.height=-20; lf.weight=400;
    small=CreateFontIndirectW(&lf);
#ifdef USB_CHILD
    if(SetTimer(h,1,300000,0)) {
#else
    if(SetTimer(h,1,90000,0)) {
#endif
#ifdef NEXT695
        ui695_after_create(h);
#else
        ShowWindow(h,5); UpdateWindow(h);
#endif
        U message[16]; int ok;
#ifdef NEXT681
        while((ok=GetMessageW(message,0,0,0))>0) {
            /* 32-bit MSG: hwnd,message,wParam,lParam,time,pt. Age only
               applies to the queued pointer, never a reentrant notification. */
            ui681.msgTick=message[4];
            ui681.msgValid=message[1]>=0x200u && message[1]<=0x202u;
            DispatchMessageW(message);
            ui681.msgValid=0;
        }
#else
        while((ok=GetMessageW(message,0,0,0))>0) DispatchMessageW(message);
#endif
        if(ok<0) { problem=L"GetMessage failed"; DestroyWindow(h); }
    } else { problem=L"No timer"; DestroyWindow(h); }
#ifdef VIDEO
    video_shutdown();
#endif
    if(big) DeleteObject(big);
    if(small) DeleteObject(small);
    if(problem) { add(problem); add(L"\r\n"); }
    field(L"Timeout: ",timedout);
    field(L"\r\nPointer releases: ",taps);
    for(U i=0;i<32 && i<taps;i++) {
        field(L"\r\nxy ",points[i]&65535); field(L",",points[i]>>16);
    }
#ifdef VIDEO
    video_report();
#elif defined(AUDIO)
    audio_report();
#else
    add(L"\r\nGDI BitBlt: "); add(!graphics?L"skipped":graphics==1?L"ok":L"failed");
    field(L"\r\nCopies: ",frames); field(L"\r\nElapsed ms: ",ms);
    add(L"\r\nPlaySound: "); add(!sound?L"skipped":sound==1?L"ok":L"failed");
    add(L"\r\nHeard: "); add(!heard?L"unanswered":heard==1?L"yes":L"no");
#endif
    add(L"\r\n[END]\r\n");
}

