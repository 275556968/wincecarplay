// A fixed duration PCM file, also played by the stock music app for comparison.
#define BYTES (7*44100*4)
static U clip[11+BYTES/4];
extern U ReadFile(U,void*,U,U*,void*);
extern U CreateThread(void*,U,U(*)(void*),void*,U,U*);
extern U WaitForSingleObject(U,U);
extern void Sleep(U);
static U worker,source,current,blocked;
typedef struct { U attempts,answer,elapsed,error; const C *step; } Trial;
static Trial trial[4];
static int load_clip(void) {
    U f=CreateFileW(L"\\USB Disk\\CEProbe\\STEREO.WAV",0x80000000,1,0,3,0x80,0);
    if(f==0xffffffff) return 0;
    U n=0,ok=ReadFile(f,clip,sizeof(clip),&n,0);
    CloseHandle(f);
    return ok && n==sizeof(clip) && clip[0]==0x46464952 && clip[1]==BYTES+36 &&
           clip[2]==0x45564157 && clip[3]==0x20746d66 && clip[4]==16 && clip[5]==0x20001 &&
           clip[6]==44100 && clip[7]==176400 && clip[8]==0x100004 &&
           clip[9]==0x61746164 && clip[10]==BYTES;
}
typedef struct { U *data; U size,recorded,user; volatile U flags; U loops,next,reserved; } WaveHeader;
static WaveHeader header;
static U format[5];
typedef U (*BufferFn)(U,WaveHeader*,U);
static void direct(U core,Trial *t) {
    U (*open)(U*,U,void*,U,U,U)=GetProcAddressW(core,L"waveOutOpen");
    BufferFn prepare=GetProcAddressW(core,L"waveOutPrepareHeader");
    BufferFn write=GetProcAddressW(core,L"waveOutWrite");
    BufferFn unprepare=GetProcAddressW(core,L"waveOutUnprepareHeader");
    U (*reset)(U)=GetProcAddressW(core,L"waveOutReset");
    U (*close)(U)=GetProcAddressW(core,L"waveOutClose");
    if(!open || !prepare || !write || !unprepare || !reset || !close) return;
    for(U i=0;i<4;i++) format[i]=clip[5+i];
    U dev=0;
    t->step=L"open"; t->error=open(&dev,0,format,0,0,0);
    if(t->error) return;
    header.data=clip+11; header.size=BYTES;
    header.flags=header.recorded=header.user=header.loops=header.next=header.reserved=0;
    t->step=L"prepare"; t->error=prepare(dev,&header,sizeof(header));
    if(!t->error) {
        t->step=L"write"; t->error=write(dev,&header,sizeof(header));
        if(!t->error) {
            U start=GetTickCount();
            while(!(header.flags&1) && GetTickCount()-start<9500) Sleep(25);
            if(!(header.flags&1)) {
                t->step=L"timeout"; t->error=1460;
                reset(dev);  // Only our own outstanding buffer on our own handle.
            }
        }
        U rc=unprepare(dev,&header,sizeof(header));
        if(rc) { t->step=L"unprepare"; t->error=rc; blocked=1; }
    }
    U rc=close(dev);
    if(rc) { t->step=L"close"; t->error=rc; blocked=1; }
}
static U playback(void *arg) {
    Trial *t=arg;
    U core=GetModuleHandleW(L"coredll.dll"), start=GetTickCount();
    t->step=L"missing API"; t->error=127;
    if(core && (t==trial || t==trial+2)) {
        U (*play)(const void*,U,U)=GetProcAddressW(core,L"PlaySoundW");
        if(play) { t->step=L"PlaySound"; t->error=play(clip,0,0x16)?0:1; }
    } else if(core) direct(core,t);
    t->elapsed=GetTickCount()-start;
    if(!t->error) t->step=L"ok";
    return 0;
}
static void audio_poll(U h) {
    if(worker && WaitForSingleObject(worker,0)==0) {
        CloseHandle(worker); worker=0;
        KillTimer(h,2);
        InvalidateRect(h,0,0);
    }
}
static void audio_click(U h,U k) {
    if(k==1 || k==2) { source=k; current=0; return; }
    if(!source) return;
    if(k==3 || k==4) {
        if(blocked) return;
        current=(source-1)*2+k-2;
        Trial *t=&trial[current-1];
        t->attempts++; t->answer=0; t->elapsed=0;
        t->error=1; t->step=L"worker";
        if(SetTimer(h,2,100,0)) {
            worker=CreateThread(0,0,playback,t,0,0);
            if(!worker) KillTimer(h,2);
        }
    } else if(current && k>=5 && k<=8) trial[current-1].answer=k-4;
}
static U hit(U p) {
    int a=p&65535,b=p>>16;
    if(a<40 || a>=760) return 0;
    if(b>=386 && b<456) return 9;
    if(b>=292 && b<366) {
        for(int i=0;i<4;i++) if(a>=40+i*182 && a<214+i*182) return 5+i;
    }
    if(a>=392 && a<408) return 0;
    if(b>=60 && b<128) return a<392?1:2;
    if(b>=142 && b<228) return a<392?3:4;
    return 0;
}
static const C *choice(U n) {
    return n==1?L"无声":n==2?L"仅主驾":n==3?L"左右分明":n==4?L"其他":L"待选";
}
static void paint(U dc) {
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    text(dc,36,4,240,55,AQUA,small,L"CEProbe  0.4");
    text(dc,250,4,760,55,BRIGHT,small,L"请先标记当前音源  /  不会切换原车音源");
    for(U i=0;i<2;i++) {
        int l=40+368*i;
        U on=source==i+1;
        fill(dc,l,60,l+352,128,on?AQUA:PANEL);
        text(dc,l,60,l+352,128,on?BG:BRIGHT,big,i?L"CD":L"AUX");
        fill(dc,l,142,l+352,228,PANEL);
        text(dc,l,142,l+352,195,source?BRIGHT:DIM,big,i?L"B   waveOut":L"A   PlaySound");
        const C *label=L"7 s";
        U index=source?(source-1)*2+i:0;
        if(source && current==index+1 && worker) label=L"播放中...";
        else if(source && trial[index].attempts) label=trial[index].error?L"API error":choice(trial[index].answer);
        text(dc,l,193,l+352,225,GOLD,small,label);
    }
    const C *status=!source?L"先点 AUX 或 CD，再点 A 或 B":
        worker?L"正在播放，等待结束后再选听感":blocked?L"音频设备未释放，请保存退出":
        !current?L"调低音量，点 A 或 B 播放相同的立体声语音":
        current&1?L"请记录 A 的听感，再试 B":L"请记录 B 的听感，完成后保存";
    text(dc,40,230,760,290,GOLD,small,status);
    for(U i=0;i<4;i++) {
        int l=40+i*182;
        U selected=current && !worker && trial[current-1].answer==i+1;
        fill(dc,l,292,l+174,366,selected?AQUA:PANEL);
        text(dc,l,292,l+174,366,selected?BG:BRIGHT,big,choice(i+1));
    }
    fill(dc,40,386,760,456,worker?PANEL:AQUA);
    text(dc,40,386,760,456,worker?DIM:BG,big,L"保存并退出   SAVE AND EXIT");
}
static void audio_report(void) {
    for(U i=0;i<4;i++) {
        Trial *t=trial+i;
        if(!t->attempts) continue;
        add(i<2?L"\r\n[AUX":L"\r\n[CD");
        add(i&1?L" / waveOut 0]":L" / PlaySound]");
        field(L"\r\nAttempts: ",t->attempts);
        add(L"\r\nStage: "); add(t->step);
        field(L"\r\nResult: ",t->error);
        field(L"\r\nElapsed ms: ",t->elapsed);
        add(L"\r\nHeard: "); add(choice(t->answer));
    }
}
