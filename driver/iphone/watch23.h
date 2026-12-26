// A callback owns its slot from the atomic step claim until gate == DONE.
// Never turn an idle timeout into a stop after losing a race with that claim.
#ifdef PASSIVE630
enum { RECONNECT23=20000, FIRST_WORK23=15000, SECOND_WORK23=45000 };
#elif defined(NEXT680)
enum { RECONNECT23=20000, FIRST_WORK23=15000, SECOND_WORK23=145000 };
#elif defined(NEXT677)
enum { RECONNECT23=20000, FIRST_WORK23=15000, SECOND_WORK23=115000 };
#elif defined(PAIR46)
enum { RECONNECT23=20000, FIRST_WORK23=15000, SECOND_WORK23=80000 };
#else
enum { RECONNECT23=20000, FIRST_WORK23=15000, SECOND_WORK23=15000 };
#endif
static U firstSeen23,secondSeen23,firstAt23,secondAt23,stopping23;
static U stopAt23,stopStep23,stopSlot23;
static const C *stopCause23;

static int idleClose23(Snapshot *p) {
    if(p->gate==DONE12) return 1;
    U old=InterlockedCompareExchange(&p->step,0xffffffffu,0);
    if(old!=0 && old!=0xffffffffu) return 0;
    p->gate=0;
    return 1;
}
static void stop23(Session20 *x,const C *cause,U now) {
    if(stopping23) return;
#ifdef NEXT681
    ui681_stopping();
#endif
    stopping23=1;
    stopCause23=cause;
    stopAt23=now-started;
    stopSlot23=x->first.gate==DONE12?2:1;
    stopStep23=stopSlot23==2?x->after.step:x->first.step;
    x->first.mode.stop=1;
    x->after.mode.stop=1;
}
static void timing23(const Session20 *x) {
    U now=GetTickCount();
    add(L"stopSource="); add(stopCause23?stopCause23:L"none");
    field(L" stopMs=",stopAt23); field(L" slot=",stopSlot23); field(L" stopStep=",stopStep23);
    field(L" firstStop=",x->first.mode.stop); field(L" secondStop=",x->after.mode.stop);
    add(L"\r\n");
    field(L"firstSeen=",firstSeen23); field(L" firstMs=",firstSeen23?firstAt23-started:0);
    field(L" waitStarted=",waiting20); field(L" secondSeen=",secondSeen23);
    field(L" reconnectMs=",waiting20?(secondSeen23?secondAt23:now)-wait20:0);
    field(L" secondWorkMs=",secondSeen23?now-secondAt23:0);
    add(L"\r\n");
}
static void countdown23(U left) {
    remaining=0;
    while(left>0) {
        remaining++;
        if(left<=1000) break;
        left-=1000;
    }
}
static void tick20(U h,int cancel) {
    Session20 *x=session20();
    Snapshot *p=&x->after;
    U now=GetTickCount(),elapsed=now-started;
    if(cancel) {
#ifdef NEXT683
        const C *c683 = cancel==1?L"button":cancel==2?L"close":cancel==3?L"esc":
                          cancel==4?L"menuDisconnect":cancel==5?L"menuReport":L"menuExit";
        stop23(x,c683,now);
#else
        stop23(x,cancel==1?L"button":cancel==2?L"close":L"esc",now);
#endif
    }
    if(!firstSeen23 && snap->step && snap->step!=0xffffffffu) {
        firstSeen23=1;
        firstAt23=now;
    }
    if(snap->gate!=DONE12) {
#ifdef NEXT688
        if(x->directCfg6_688 && !secondSeen23 && x->first.step>=16u) {
            pair684_commit_if_ready(x);
        }
#endif
#ifdef NEXT683
        if(!stopping23 && !settings683.permanentMode && !firstSeen23 && elapsed>=WAIT_SECONDS*1000) {
#else
        if(!stopping23 && !firstSeen23 && elapsed>=WAIT_SECONDS*1000) {
#endif
            if(idleClose23(snap)) {
                if(snap->gate==DONE12) goto reconnect;
                stopCause23=L"firstWait"; stopAt23=elapsed; stopSlot23=1;
                finish12(h,L"timeout"); return;
            }
            firstSeen23=1; firstAt23=now;
        }
#ifdef NEXT683
        if(firstSeen23 && !settings683.permanentMode && now-firstAt23>=FIRST_WORK23) stop23(x,L"firstWork",now);
#else
        if(firstSeen23 && now-firstAt23>=FIRST_WORK23) stop23(x,L"firstWork",now);
#endif
        if(stopping23) {
            if(!idleClose23(snap)) goto release;
            if(snap->gate==DONE12) goto reconnect;
            finish12(h,L"stop"); return;
        }
        if(x->prefStage==1) {
            U rc=prefer21(x);
            x->prefError=rc;
            InterlockedCompareExchange(&x->prefStage,rc?3:2,1);
        }
#ifdef NEXT683
        if(settings683.permanentMode) {
            remaining=0u;
        } else {
            U lim=firstSeen23?FIRST_WORK23:(U)(WAIT_SECONDS*1000);
            U sp=firstSeen23?(now-firstAt23):elapsed;
            countdown23(sp<lim?lim-sp:0u);
        }
#else
        countdown23(firstSeen23?FIRST_WORK23-(now-firstAt23):WAIT_SECONDS*1000-elapsed);
#endif
        InvalidateRect(h,0,0); return;
    }
reconnect:
#ifdef NEXT688
    if(x->directCfg6_688 && snap->gate==DONE12) { finish12(h,L"directCfg6Done"); return; }
#endif
    if(!waiting20) { waiting20=1; wait20=now; }
    if(!secondSeen23 && p->step && p->step!=0xffffffffu) {
        secondSeen23=1; secondAt23=now;
    }
#ifdef NEXT684
    if(secondSeen23) pair684_commit_if_ready(x);
#endif
    if(p->gate==DONE12) { finish12(h,L"secondCallback"); return; }
    if(stopping23 || p->mode.stop || snap->mode.stop || !x->attempted ||
       snap->mode.cleanup || (x->code==1 && x->reply)) {
        if(idleClose23(p)) {
            finish12(h,p->gate==DONE12?L"secondCallback":stopping23?L"stop":
                !x->attempted?L"callback":L"transitionEnd");
            return;
        }
        stop23(x,L"transition",now);
        goto release;
    }
#ifdef NEXT683
    if(!secondSeen23 && !settings683.permanentMode && now-wait20>=RECONNECT23) {
#else
    if(!secondSeen23 && now-wait20>=RECONNECT23) {
#endif
        if(idleClose23(p)) {
            if(p->gate==DONE12) {
                secondSeen23=1; secondAt23=now;
                finish12(h,L"secondCallback"); return;
            }
            stopCause23=L"secondWait"; stopAt23=elapsed; stopSlot23=2;
            finish12(h,L"secondTimeout"); return;
        }
        secondSeen23=1; secondAt23=now;
    }
#ifdef NEXT683
    if(secondSeen23 && !settings683.permanentMode && now-secondAt23>=SECOND_WORK23) {
#else
    if(secondSeen23 && now-secondAt23>=SECOND_WORK23) {
#endif
        stop23(x,L"secondWork",now);
        goto release;
    }
#ifdef NEXT683
    if(settings683.permanentMode) {
        remaining=0u;
    } else {
        U lim=secondSeen23?SECOND_WORK23:RECONNECT23;
        U sp=secondSeen23?(now-secondAt23):(now-wait20);
        countdown23(sp<lim?lim-sp:0u);
    }
#else
    countdown23(secondSeen23?SECOND_WORK23-(now-secondAt23):RECONNECT23-(now-wait20));
#endif
    note=secondSeen23?L"正在检测，暂时不要拔线。":L"如提示安装驱动，请取消。请勿拔线。";
#ifdef NEXT680
    if(!vid680_active()) InvalidateRect(h,0,0);
#elif defined(NEXT679)
    if(!vid679_active()) InvalidateRect(h,0,0);
#else
    InvalidateRect(h,0,0);
#endif
    return;
release:
    note=L"等待系统释放 USB，请勿拔线。";
    InvalidateRect(h,0,0);
}
