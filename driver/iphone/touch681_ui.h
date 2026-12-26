#ifndef TOUCH681_UI_H
#define TOUCH681_UI_H
/* Window-thread side. No lwIP, socket waits, payload creation or storage of a
   touch trace. Coordinates live only for the current contact and queued events. */
static void tick20(U,int);
enum { G681_NONE, G681_PHONE, G681_EXIT, G681_YES, G681_BACK, G681_IGNORE };
typedef struct {
    U h, owner, x, y, epoch, cfg, active, confirm, closing, focused;
    U captured, painted, drawState, cutTick, cutValid, msgTick, msgValid, prevPoll;
    U (*setCapture)(U);
    U (*getCapture)(void);
    U (*releaseCapture)(void);
} TouchUi681;
static TouchUi681 ui681;
static U inputResult681[I681_COUNT];

static Touch681 *ui681_link(void) {
    return vid680.ring && vid680.ring->input681.magic==T681_MAGIC ?
           &vid680.ring->input681 : 0;
}
static void ui681_cut(void) {
    pressed=0;
    ui681.cutTick=GetTickCount();
    ui681.cutValid=1;
}
static void ui681_start(U h) {
    vid680_wipe_mem(&ui681,sizeof(ui681));
    vid680_wipe_mem(inputResult681,sizeof(inputResult681));
    ui681.h=h;
    ui681.focused=1;
    vid681Origin=started;
    ui681_cut();
    U lib=GetModuleHandleW(L"coredll.dll");
    if(lib) {
        ui681.setCapture=(U (*)(U))GetProcAddressW(lib,L"SetCapture");
        ui681.getCapture=(U (*)(void))GetProcAddressW(lib,L"GetCapture");
        ui681.releaseCapture=(U (*)(void))GetProcAddressW(lib,L"ReleaseCapture");
    }
}
static U ui681_inside(int x0,int y0) {
    return (U)x0<720u && (U)y0<432u;
}
static U ui681_scale(int p,U n) {
    /* Fixed 9:10 display scale; clamp drag endpoints, never reinterpret a
       captured negative coordinate as a large unsigned point. */
    if(p<=0)return 0;
    if((U)p>=n)return n==720u?799u:479u;
    return ((U)p*10u+4u)/9u;
}
static U ui681_local(int px,int py) {
    if(!ui681.painted || py<432 || py>=480 || px<0 || px>=800)return 0;
    if(px>=600)return ui681.confirm?G681_BACK:G681_EXIT;
    if(ui681.confirm && px<200)return G681_YES;
    return 0;
}
static U ui681_can_send(Touch681 *t) {
    return t && !ui681.closing && ui681.focused && vid680_active() &&
           vid680.hdrOk && !vid680.ring->stop_flag && !t->closing &&
           vid681Scene && t681_load(&t->ready)==vid681Scene;
}
static void ui681_paint(U dc) {
    Touch681 *t=ui681_link();
    if(!t || !dc)return;
    U ready=ui681_can_send(t);
    /* CVR renders to [0,720) x [0,432). Never paint on that plane. */
    SetBkMode(dc,1);
    fill(dc,720,0,800,432,BG);
#ifdef NEXT682
    text(dc,720,12,800,54,AQUA,small,L"6.82");
#else
    text(dc,720,12,800,54,AQUA,small,L"6.81");
#endif
    text(dc,720,168,800,206,DIM,small,L"触控");
    text(dc,720,206,800,250,ready?AQUA:GOLD,small,ready?L"就绪":L"等待");
    fill(dc,0,432,800,480,PANEL);
    if(ui681.closing) {
        text(dc,0,432,800,480,GOLD,small,L"正在结束，请等待…");
    } else if(ui681.confirm) {
        fill(dc,0,432,200,480,RGB(153,51,35));
        text(dc,0,432,200,480,BRIGHT,small,L"确认退出");
        text(dc,200,432,600,480,BRIGHT,small,L"退出 CarPlay 测试？");
        fill(dc,600,432,800,480,RGB(22,82,90));
        text(dc,600,432,800,480,BRIGHT,small,L"取消");
    } else {
        text(dc,0,432,600,480,BRIGHT,small,L"CarPlay   /   单指触控   ·   120 秒测试");
        fill(dc,600,432,800,480,RGB(22,82,90));
        text(dc,600,432,800,480,BRIGHT,small,L"退出测试");
    }
    ui681.drawState=ready;
    ui681.painted=1;
    M681(t,BarPaint)++;
}
static void ui681_redraw(void) {
    U dc=GetDC(ui681.h);
    ui681.painted=0;
    if(dc) {
        ui681_paint(dc);
        ReleaseDC(ui681.h,dc);
    } else InvalidateRect(ui681.h,0,0);
}
static void ui681_uncapture(void) {
    /* ReleaseCapture can synchronously dispatch WM_CAPTURECHANGED. */
    U had=ui681.captured;
    ui681.owner=G681_NONE;
    ui681.captured=0;
    ui681.x=ui681.y=ui681.epoch=ui681.cfg=0;
    if(had && ui681.getCapture()==ui681.h)ui681.releaseCapture();
}
static void ui681_cancel(void) {
    Touch681 *t=ui681_link();
    if(t && ui681.owner==G681_PHONE) {
        M681(t,Cancel)++;
        t681_put(t,ui681.epoch,T681_CANCEL,ui681.x,ui681.y);
    }
    if(t && ui681.owner!=G681_NONE) M681(t,Cancelled)++;
    ui681_uncapture();
    pressed=0;
}
static void ui681_stopping(void) {
    if(ui681.closing)return;
    Touch681 *t=ui681_link();
    ui681.closing=1;
    if(t)M681(t,HeldStop)=ui681.owner==G681_PHONE;
    ui681_cancel();
    if(t)t->closing=1;
    ui681_cut();
}
static void ui681_finish(void) {
    Touch681 *t=ui681_link();
    ui681_stopping();
    if(t) {
        U now=t681_ms(t);
        M681(t,CloseAt)=now;
        M681(t,UiClosed)=1;
        if(t->wire)M681(t,HeldWire)=1;
        if(M681(t,LastRenderAt))t681_max(&M681(t,IdleMax),now-M681(t,LastRenderAt));
        for(U i=0;i<I681_COUNT;i++)inputResult681[i]=t->v[i];
    }
    ui681.active=ui681.confirm=ui681.painted=0;
    ui681_cut();
}
static void ui681_poll(U h) {
    Touch681 *t=ui681_link();
    if(!t || ui681.closing)return;
    U before=GetTickCount();
    if(ui681.prevPoll)t681_max(&M681(t,UiGap),before-ui681.prevPoll);
    ui681.prevPoll=before;
    vid680_poll(h);
    if(ui681_link()!=t || ui681.closing)return;
    t681_max(&M681(t,PollMax),GetTickCount()-before);
    if(!vid680_active())return;
    if(!ui681.active) {
        ui681.active=1;
        ui681_cancel();
        ui681_redraw();
        ui681_cut();
    } else {
        if(ui681.owner==G681_PHONE &&
           (!ui681_can_send(t) || ui681.epoch!=vid681Scene || ui681.cfg!=vid681Config))
            ui681_cancel();
        if(!ui681.painted || ui681.drawState!=ui681_can_send(t))ui681_redraw();
    }
}
/* Return true iff the legacy button table must NOT see this window message. */
static int ui681_input(U h,U msg,U w,U l) {
    Touch681 *t=ui681_link();
    if(msg==8u || msg==0x1fu || msg==0x215u || (msg==24u && !w) ||
       (msg==6u && !(w&0xffffu))) {
        if(msg==0x215u && !ui681.owner)return 0;
        if(msg==8u || msg==24u || msg==6u)ui681.focused=0;
        if(t && ui681.owner)M681(t,Lost)++;
        ui681_cancel();
        ui681_cut();
        if(ui681.confirm && !ui681.focused) { ui681.confirm=0; ui681.painted=0; }
        return 0;
    }
    if(msg==7u || (msg==6u && (w&0xffffu)) || (msg==24u && w)) {
        ui681.focused=1;return 0;
    }
    if(msg!=0x201u && msg!=0x200u && msg!=0x202u)return 0;
    if(ui681.msgValid && ui681.cutValid && (int)(ui681.msgTick-ui681.cutTick)<0) {
        if(t)M681(t,Stale)++;
        return 1;
    }
    if(!t || !ui681.active) return playing && ui681.closing;
    if(msg==0x201u)M681(t,WinDown)++;
    else if(msg==0x202u)M681(t,WinUp)++;
    else M681(t,WinMove)++;
    if(ui681.msgValid) {
        U age=GetTickCount()-ui681.msgTick;
        if((int)age>=0)t681_max(&M681(t,LagMax),age);
    }
    if(ui681.closing || !ui681.focused || !playing || phase!=WAIT_PHONE) {
        if(ui681.owner)ui681_cancel();
        return 1;
    }
    int px=(short)(l&65535u), py=(short)(l>>16);
    U lx=ui681_scale(px,720u),ly=ui681_scale(py,432u);
    if(msg==0x201u) {
        if(ui681.owner)ui681_cancel();
        U local=ui681_local(px,py);
        if(local)ui681.owner=local;
        else if(!ui681.confirm && ui681_inside(px,py)) {
            M681(t,Down)++;
            if(!M681(t,InputAt))M681(t,InputAt)=t681_ms(t);
            if(!ui681_can_send(t)) {
                M681(t,NotReady)++;ui681.owner=G681_IGNORE;return 1;
            }
            if(!t681_put(t,vid681Scene,T681_DOWN,lx,ly)) {
                ui681.owner=G681_IGNORE;return 1;
            }
            ui681.owner=G681_PHONE;
            ui681.epoch=vid681Scene;ui681.cfg=vid681Config;
            ui681.x=lx;ui681.y=ly;
        } else {
            M681(t,Outside)++;ui681.owner=G681_IGNORE;return 1;
        }
        if(ui681.setCapture && ui681.getCapture && ui681.releaseCapture) {
            ui681.setCapture(h);
            if(ui681.owner && ui681.getCapture()==h) {
                ui681.captured=1;M681(t,Capture)++;
            }
        }
        return 1;
    }
    if(!ui681.owner)return 1;
    if(ui681.owner==G681_PHONE) {
        if(!ui681_can_send(t) || ui681.epoch!=vid681Scene || ui681.cfg!=vid681Config) {
            ui681_cancel();return 1;
        }
        if(msg==0x200u) {
            M681(t,Move)++;
            if(!ui681.captured && !ui681_inside(px,py)) {
                ui681_cancel();return 1;
            }
            ui681.x=lx;ui681.y=ly;
            t681_put(t,ui681.epoch,T681_MOVE,lx,ly);
            return 1;
        }
        M681(t,Up)++;
        t681_put(t,ui681.epoch,T681_UP,lx,ly);
        ui681_uncapture();
        return 1;
    }
    if(ui681.owner!=ui681_local(px,py))ui681.owner=G681_IGNORE;
    if(msg==0x202u) {
        U local=ui681.owner;
        ui681_uncapture();
        if(local==G681_IGNORE)return 1;
        if(local==G681_YES) {
            M681(t,Confirm)++;
            ui681_stopping();
            ui681_redraw();
            tick20(h,1);
            return 1;
        }
        if(local==G681_EXIT) { M681(t,Ask)++;ui681.confirm=1; }
        else if(local==G681_BACK) { M681(t,Back)++;ui681.confirm=0; }
        ui681_redraw();
        ui681_cut();
    }
    return 1;
}
static void ui681_report(void) {
#define I681_LINE(row,a,b,c,d,e,f,g,h) \
    add(L"lwI681" L## #row L"="); \
    for(U i=0;i<8u;i++){ if(i)put(',');field(L"",inputResult681[I681_##a+i]); } \
    add(L"\r\n");
    T681_ROWS(I681_LINE)
#undef I681_LINE
}
#endif
