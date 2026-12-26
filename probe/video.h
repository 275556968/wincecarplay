// VIDEO.EXE: no COM, DirectDraw, renderer or graph calls in the controller.
#include "channel.h"
typedef struct { U process,thread,pid,tid; } Process;
extern U CreateProcessW(const C*,C*,void*,void*,U,U,void*,C*,void*,Process*);
extern U WaitForSingleObject(U,U), TerminateProcess(U,U);
static U playing,phase,which,deadline,last_step,child,copied,stopping,exit_requested;
static Channel local;
static U launched,abnormal;
static U result[5],verdict[5],sync_vote[5];
static const C *step_name(U step) {
    if(!step) return L"启动中";
    if(step<5) return L"初始化";
    if(step==5) return L"打开文件";
    if(step<9) return L"建立画面";
    return step==9?L"播放中":L"释放资源";
}
static const C *shortname(U i) { return clipname(i)+18; }
static const C *seen(U val) {
    return val==1?L"流畅":val==2?L"卡顿":val==3?L"无画面":val==4?L"其他":L"未选";
}
static const C *heard_sync(U val) {
    return val==1?L"基本同步":val==2?L"明显错位":val==3?L"无声":val==4?L"无法判断":L"未选";
}
enum {READY, NEXT, RUNNING, RATE, SYNC, DONE};
static void paint(U dc) {
    SetBkMode(dc,1);
    if(phase!=RUNNING) {
        fill(dc,0,0,800,480,BG);
        fill(dc,40,25,46,63,AQUA);
        text(dc,55,12,280,76,BRIGHT,big,L"CEProbe  0.7");
        text(dc,388,12,765,76,DIM,small,L"VIDEO    /    DirectShow");
        if(phase==READY) {
            text(dc,20,80,780,160,BRIGHT,big,L"停车后测试    /    低音量 AUX");
            text(dc,25,155,775,208,DIM,small,L"前 3 段无声，最后 2 段有左右声道提示");
            text(dc,25,208,775,262,DIM,small,L"每段结束后，请按实际看到的画面选择结果");
            fill(dc,40,283,760,375,AQUA);
            text(dc,40,283,760,375,BG,big,L"开始 5 段测试   /   START");
        } else if(phase==DONE) {
            for(U i=0;i<5;i++) {
                int y=84+i*58;
                fill(dc,40,y,760,y+51,PANEL);
                text(dc,46,y,306,y+51,BRIGHT,small,shortname(i));
                text(dc,306,y,540,y+51,result[i]==1?AQUA:GOLD,small,
                    result[i]==4?(abnormal?L"助手异常":L"已停止"):!result[i]?L"未完成":result[i]==1?L"收到结束事件":result[i]==2?L"播放错误":L"未收到结束事件");
                text(dc,540,y,755,y+51,BRIGHT,small,seen(verdict[i]));
            }
        } else if(phase==RATE || phase==SYNC) {
            text(dc,30,92,770,162,AQUA,big,shortname(which));
            text(dc,20,163,780,224,BRIGHT,big,phase==RATE?L"刚才的画面如何？":L"语音与左右指示条同步吗？");
            text(dc,20,223,780,272,DIM,small,phase==RATE?L"请按实际画面选择，20 秒后跳过":L"若只有声音或看不清指示条，选无法判断");
            for(int i=0;i<4;i++) {
                int x0=40+182*i;
                fill(dc,x0,290,x0+174,372,PANEL);
                text(dc,x0,290,x0+174,372,AQUA,big,phase==RATE?seen(i+1):heard_sync(i+1));
            }
        } else {
            text(dc,40,110,760,190,BRIGHT,big,shortname(which));
            text(dc,40,214,760,284,DIM,small,L"准备独立播放器");
        }
    } else {
        fill(dc,0,0,800,400,BG);
        fill(dc,0,400,800,480,BG);
        text(dc,20,408,268,466,AQUA,small,shortname(which));
        text(dc,270,408,502,466,GOLD,small,stopping?L"正在停止":step_name(last_step));
    }
    U l=phase==RUNNING?510:40;
    fill(dc,l,405,760,470,phase==DONE?AQUA:PANEL);
    text(dc,l,405,760,470,phase==DONE?BG:BRIGHT,small,
        io_error?L"写入失败 / EXIT":stopping?L"正在停止":playing?L"停止并保存  STOP":L"保存并退出  SAVE AND EXIT");
}
static U hit(U p) {
    int cx=p&65535,cy=p>>16;
    if(cx<40 || cx>=760) return 0;
    if(cy>=405 && cy<470 && (phase!=RUNNING || cx>=510)) return 9;
    if(phase==READY && cy>=283 && cy<375) return 1;
    if((phase==RATE || phase==SYNC) && cy>=290 && cy<372) {
        for(int i=0;i<4;i++) if(cx>=40+i*182 && cx<214+i*182) return i+2;
    }
    return 0;
}
static void collect(void) {
    if(!channel) return;
    U count=channel->count;
    if(count>LOG_CAP) return;
    while(copied<count) put(channel->log[copied++]);
    checkpoint();
}
static void close_worker(void) {
    if(child) { CloseHandle(child); child=0; }
    if(channel) channel->magic=0;
    if(channel==&local) channel=0;
    disconnect();
}
static void video_shutdown(void) {
    if(child && channel) channel->stop=1;
    close_worker();
}
static void finish(U h) {
    KillTimer(h,2);
    close_worker();
    phase=DONE; playing=0; stopping=0; checkpoint();
    InvalidateRect(h,0,0);
    if(exit_requested) DestroyWindow(h);
    else SetTimer(h,1,90000,0);
}
static void request_stop(U h) {
    if(stopping) return;
    field(L"Controller: stop at stage ",channel->step);
    add(L"\r\n");
    channel->stop=1;
    if(!exit_requested) abnormal=1;
    stopping=1;
    deadline=GetTickCount()+1600;
    InvalidateRect(h,0,0);
}
static void video_cancel(U h) {
    exit_requested=1;
    if(playing) add(L"Stopped by user\r\n");
    if(child) request_stop(h);
    else finish(h);
}
static void advance(U h) {
    if(++which>=5) finish(h);
    else { phase=NEXT; deadline=GetTickCount()+500; }
}
static void launch(U h) {
    add(L"\r\nController launch: "); add(shortname(which)); add(L"\r\n"); checkpoint();
    if(io_error) { finish(h); return; }
    if(!connect_session()) {
        field(L"Shared session unavailable, mapping last error: ",map_error);
        field(L" view error: ",view_error); add(L"\r\n");
        channel=&local;
    } else if(channel->magic) {
        add(L"Existing active session\r\n");
        disconnect(); result[which]=2; finish(h); return;
    }
    channel->clip=which;
    channel->stop=channel->step=channel->outcome=channel->count=0;
    channel->magic=SESSION_MAGIC;
    copied=last_step=0;
    Process p;
    C args[]=L"CE07_0";
    args[5]='0'+which;
    launched=GetTickCount();
    if(!CreateProcessW(L"\\USB Disk\\CEProbe\\VPLAY.EXE",args,0,0,0,0,0,0,0,&p)) {
        field(L"Worker launch error: ",GetLastError()); add(L"\r\n");
        result[which]=2; finish(h); return;
    }
    child=p.process;
    if(p.thread) CloseHandle(p.thread);
    phase=RUNNING;
    field(L"Launch tick: ",launched); field(L" Worker PID: ",p.pid); add(L"\r\n"); checkpoint();
    // A worker without shared memory can run the entire clip before its first reply.
    deadline=GetTickCount()+22000;
}
static int video_click(U h,U key) {
    if(key==9) { video_cancel(h); return 1; }
    if(phase==READY && key==1) {
        if(!SetTimer(h,2,200,0)) { add(L"No video timer\r\n"); finish(h); }
        else { phase=NEXT; playing=1; deadline=GetTickCount()+300; }
    } else if((phase==RATE || phase==SYNC) && key>=2 && key<=5) {
        if(phase==RATE) {
            verdict[which]=key-1;
            add(L"Observed: "); add(seen(key-1)); add(L"\r\n"); checkpoint();
            if(which>=3) { phase=SYNC; deadline=GetTickCount()+20000; return 0; }
        } else {
            sync_vote[which]=key-1;
            add(L"AV sync: "); add(heard_sync(key-1)); add(L"\r\n"); checkpoint();
        }
        advance(h);
    }
    return 0;
}
static void monitor(U h) {
    U status=WaitForSingleObject(child,0);
    collect();
    if(status==0) {
        U value=channel->outcome;
        U code=0,core=GetModuleHandleW(L"coredll.dll");
        U (*get_exit)(U,U*)=core?GetProcAddressW(core,L"GetExitCodeProcess"):0;
        if(get_exit && get_exit(child,&code)) field(L"Worker exit code: ",code);
        else { code=0; add(L"Worker exit code unavailable"); }
        field(L" stage: ",channel->step); field(L" outcome: ",value);
        field(L" chars: ",channel->count); field(L" elapsed ms: ",GetTickCount()-launched);
        add(L"\r\n");
        if(!stopping && !channel->step && code>EXIT_BASE && code<=EXIT_BASE+3) {
            value=code-EXIT_BASE;
            add(L"Result via exit code, see VP trace\r\n");
        } else if(stopping || channel->step!=12 || value<1 || value>3) {
            result[which]=4;
            if(!stopping) { abnormal=1; add(L"Worker exited unexpectedly\r\n"); }
            finish(h);
            return;
        }
        result[which]=value;
        close_worker();
        if(value==2) advance(h);
        else { phase=RATE; deadline=GetTickCount()+20000; }
        return;
    }
    U step=channel->step;
    if(!stopping && step!=last_step) {
        last_step=step;
        deadline=GetTickCount()+(step==9?16500:8000);
        InvalidateRect(h,0,0);
    }
    if(!stopping && status!=258) { add(L"Wait error\r\n"); request_stop(h); }
    if((int)(GetTickCount()-deadline)<0) return;
    if(!stopping) {
        add(L"Stage timeout\r\n"); request_stop(h);
    } else if(stopping==1) {
        // Only this process's still-running child, after cooperative stop has failed.
        if(status==258 && TerminateProcess(child,1460)) add(L"Worker termination requested\r\n");
        else add(L"Worker termination not confirmed\r\n");
        stopping=2; deadline=GetTickCount()+2000; checkpoint();
    } else {
        add(L"Worker did not signal exit\r\n");
        result[which]=4;
        problem=L"Worker still busy";
        finish(h);
    }
}
static void video_tick(U h) {
    if(!playing) return;
    U prev=phase;
    if(io_error && !child) { finish(h); return; }
    if(phase==NEXT && (int)(GetTickCount()-deadline)>=0) launch(h);
    else if(phase==RUNNING) {
        if(io_error) request_stop(h);
        monitor(h);
    } else if((phase==RATE || phase==SYNC) && (int)(GetTickCount()-deadline)>=0) {
        add(L"Rating skipped\r\n"); advance(h);
    }
    if(playing && (phase!=prev || phase==NEXT)) InvalidateRect(h,0,0);
}
static void video_report(void) {
    add(L"\r\n[Summary]\r\n");
    for(U i=0;i<5;i++) {
        add(shortname(i)); field(L" result=",result[i]);
        add(L" observed="); add(seen(verdict[i]));
        if(i>=3) { add(L" sync="); add(heard_sync(sync_vote[i])); }
        add(L"\r\n");
    }
}
