#ifndef UI683_H
#define UI683_H

/* DiPlay-inspired dark 800x480 Home, Settings, Fullscreen 1:1 CarPlay touch,
   top-edge swipe-down / top-right 1.5 s long-press / ESC Quick Menu for CEProbe 6.83 SD.
   Reuses touch681.h ring & lwI681* row format with 1:1 fullscreen (0..799, 0..479). */

static void tick20(U, int);
static void start12(U);
static void finish12(U, const C *);
static void save_report683(U);
static void release_session_map683(void);
static void reconnect_reset683(U);
static Session20 *session20(void);
static const C *verdict(void);
static U waiting20, secondSeen23, stopping23;

enum {
    PAGE683_HOME = 0,
    PAGE683_SETTINGS,
    PAGE683_CONNECTING,
    PAGE683_CARPLAY,
    PAGE683_QUICK_MENU,
    PAGE683_RETURN,
    PAGE683_SAVED
};

enum {
    G681_NONE = 0,
    G681_PHONE,
    G683_SWIPE_PEND,
    G683_CORNER_HOLD,
    G681_IGNORE,
    /* Quick Menu hit targets */
    QM683_RESUME = 10,
    QM683_NIGHT,
    QM683_AUDIO,
    QM683_DISCONNECT,
    QM683_REPORT,
    QM683_EXIT,
    /* Home / Settings / Return targets */
    UI683_HOME_START = 20,
    UI683_HOME_SETTINGS,
    UI683_HOME_REPORT,
    UI683_HOME_EXIT,
    UI683_SET_BACK = 30,
    UI683_SET_MODE,
    UI683_SET_AUDIO,
    UI683_SET_USBSZ,
    UI683_SET_NIGHT,
    UI683_SET_DECODE,
    UI683_SET_REPORT,
    UI683_CONN_CANCEL = 40,
    UI683_RET_SAVE = 50,
    UI683_RET_HOME,
    UI683_RET_EXIT
};

/* Persistent in-memory settings across disconnect/reconnect within one run. */
typedef struct {
    U permanentMode; /* 1 = permanent normal use, 0 = 120 s diagnostic */
    U audioEnabled;  /* 1 = on, 0 = off */
    U usbReadSize;   /* 16384 (default), 8192, or 32768 */
    U nightMode;     /* 0 = day, 1 = night */
    U asyncDecode;   /* 1 = background worker thread, 0 = sync main thread */
} Settings683;

static Settings683 settings683 = { 1u, 1u, 16384u, 0u, 1u };
static U hasReport683, savedReportLen683, savedReportClean683;
static U returnHomeAfterStop683;

typedef struct {
    U h, owner, x, y, epoch, cfg, active, closing, focused;
    U captured, painted, drawState, cutTick, cutValid, msgTick, msgValid, prevPoll;
    U page, menuOpen, swipeStartX, swipeStartY, swipeStartTick;
    U cornerTick, cornerX, cornerY;
    U menuOpens, menuResumes;
    U (*setCapture)(U);
    U (*getCapture)(void);
    U (*releaseCapture)(void);
} TouchUi683;

static TouchUi683 ui681;
static U inputResult681[I681_COUNT];
static Cfg683 cfgResult683;

#define C683_BG      RGB(11, 16, 24)
#define C683_CARD    RGB(22, 31, 44)
#define C683_CARD2   RGB(29, 41, 58)
#define C683_LINE    RGB(46, 63, 86)
#define C683_ACCENT  RGB(58, 214, 178)
#define C683_AMBER   RGB(245, 190, 95)
#define C683_RED     RGB(185, 62, 52)
#define C683_TEXT    RGB(238, 245, 252)
#define C683_SUB     RGB(150, 172, 196)

static Touch681 *ui681_link(void) {
    return vid680.ring && vid680.ring->input681.magic == T681_MAGIC ?
           &vid680.ring->input681 : 0;
}

static void ui683_sync_cfg(int bump_night) {
    if (!vid680.ring || vid680.ring->magic != VID680_MAGIC) return;
    Cfg683 *c = &vid680.ring->cfg683;
    c->permanentMode = settings683.permanentMode ? 1u : 0u;
    c->audioEnabled  = settings683.audioEnabled ? 1u : 0u;
    c->usbReadSize   = settings683.usbReadSize;
    c->nightModeReq  = settings683.nightMode ? 1u : 0u;
    if (bump_night) c->nightModeGen++;
    c->asyncDecode   = settings683.asyncDecode ? 1u : 0u;
    if (aud683.ring && aud683.ring->magic == AUD683_MAGIC) {
        aud683.ring->audio_enabled = settings683.audioEnabled ? 1u : 0u;
    }
}

static void ui681_cut(void) {
    pressed = 0;
    ui681.cutTick = GetTickCount();
    ui681.cutValid = 1u;
}

static void ui681_start(U h) {
    U saved_page = ui681.page;
    vid680_wipe_mem(&ui681, sizeof(ui681));
    vid680_wipe_mem(inputResult681, sizeof(inputResult681));
    vid680_wipe_mem(&cfgResult683, sizeof(cfgResult683));
    ui681.h = h;
    ui681.focused = 1u;
    ui681.page = saved_page;
    vid681Origin = started;
    ui681_cut();
    U lib = GetModuleHandleW(L"coredll.dll");
    if (lib) {
        ui681.setCapture = (U (*)(U))GetProcAddressW(lib, L"SetCapture");
        ui681.getCapture = (U (*)(void))GetProcAddressW(lib, L"GetCapture");
        ui681.releaseCapture = (U (*)(void))GetProcAddressW(lib, L"ReleaseCapture");
    }
}

static U ui683_clamp(int p, U maxv) {
    if (p <= 0) return 0u;
    if ((U)p > maxv) return maxv;
    return (U)p;
}

static U ui681_can_send(Touch681 *t) {
    return t && !ui681.closing && ui681.focused && vid680_active() &&
           !ui681.menuOpen && !vid680.ring->stop_flag && !t->closing &&
           vid681Scene && t681_load(&t->ready) == vid681Scene;
}

static void ui683_btn(U dc, int l, int t, int r, int b, U bg, U fg, U font, const C *label) {
    fill(dc, l, t, r, b, bg);
    text(dc, l, t, r, b, fg, font, label);
}

static void ui683_paint_home(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 360, 60, C683_TEXT, big, L"CEProbe  CarPlay");
    text(dc, 380, 16, 764, 60, C683_SUB, small, L"6.83  ·  800×480  ·  SD");

    /* Left primary card */
    fill(dc, 36, 78, 496, 412, C683_CARD);
    fill(dc, 36, 78, 496, 83, C683_ACCENT);
    text(dc, 60, 102, 472, 148, C683_TEXT, big, L"有线 CarPlay 准备就绪");
    text(dc, 60, 152, 472, 192, C683_SUB, small, L"点击开始后，接入已解锁的 iPhone");
    text(dc, 60, 194, 472, 232, C683_AMBER, small,
         settings683.permanentMode ? L"模式：正式常驻   ·   无 120 秒限制" :
                                     L"模式：120 秒诊断");
    text(dc, 60, 232, 472, 268, C683_SUB, small,
         settings683.audioEnabled ?
             (settings683.usbReadSize == 8192u ? L"音频：开启   ·   USB 读块：8 KB" :
              settings683.usbReadSize == 32768u ? L"音频：开启   ·   USB 读块：32 KB" :
                                                  L"音频：开启   ·   USB 读块：16 KB") :
             (settings683.usbReadSize == 8192u ? L"音频：关闭   ·   USB 读块：8 KB" :
              settings683.usbReadSize == 32768u ? L"音频：关闭   ·   USB 读块：32 KB" :
                                                  L"音频：关闭   ·   USB 读块：16 KB"));
    ui683_btn(dc, 60, 294, 472, 384, C683_ACCENT, C683_BG, big, L"开始连接 CarPlay");

    /* Right action cards */
    ui683_btn(dc, 518, 78, 764, 180, C683_CARD2, C683_TEXT, big, L"设置");
    ui683_btn(dc, 518, 196, 764, 298, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出诊断报告" : L"暂无新报告");
    ui683_btn(dc, 518, 314, 764, 412, RGB(70, 34, 36), C683_TEXT, big, L"退出程序");

    text(dc, 36, 426, 764, 466, C683_SUB, small,
         L"投屏中：顶部下拉 / 长按右上角 1.5 秒 呼出快捷菜单");
}

static void ui683_paint_settings(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 420, 60, C683_TEXT, big, L"设置  Settings");
    ui683_btn(dc, 600, 18, 764, 62, C683_CARD2, C683_TEXT, small, L"返回主页");

    /* Row 1 */
    ui683_btn(dc, 36, 88, 390, 192, C683_CARD, C683_TEXT, small,
              settings683.permanentMode ? L"运行模式：正式常驻（无超时）" : L"运行模式：120 秒诊断");
    ui683_btn(dc, 410, 88, 764, 192, C683_CARD, C683_TEXT, small,
              settings683.audioEnabled ? L"音频流转：开启（waveOut）" : L"音频流转：关闭（静音）");
    /* Row 2 */
    ui683_btn(dc, 36, 208, 390, 312, C683_CARD, C683_TEXT, small,
              settings683.usbReadSize == 8192u  ? L"USB 读块：8 KB" :
              settings683.usbReadSize == 32768u ? L"USB 读块：32 KB" :
                                                  L"USB 读块：16 KB（推荐）");
    ui683_btn(dc, 410, 208, 764, 312, C683_CARD, C683_TEXT, small,
              settings683.nightMode ? L"CarPlay 外观：夜间模式" : L"CarPlay 外观：日间模式");
    /* Row 3 */
    ui683_btn(dc, 36, 328, 390, 432, C683_CARD, C683_TEXT, small,
              settings683.asyncDecode ? L"解码方式：异步后台线程" : L"解码方式：主线程兼容");
    ui683_btn(dc, 410, 328, 764, 432, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出上次诊断报告到 SD 卡" : L"暂无可导出的报告");

    text(dc, 36, 442, 764, 474, C683_SUB, small,
         L"点击卡片切换参数；运行模式/USB 读块在下次连接时生效");
}

static void ui683_paint_quick_menu(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 90, 46, 710, 434, C683_CARD);
    fill(dc, 90, 46, 710, 52, C683_ACCENT);
    text(dc, 120, 66, 680, 114, C683_TEXT, big, L"CarPlay 快捷菜单");

    ui683_btn(dc, 120, 132, 680, 194, C683_ACCENT, C683_BG, big, L"继续 CarPlay");
    ui683_btn(dc, 120, 210, 390, 274, C683_CARD2, C683_TEXT, small,
              settings683.nightMode ? L"外观：夜间（点此切日间）" : L"外观：日间（点此切夜间）");
    ui683_btn(dc, 410, 210, 680, 274, C683_CARD2, C683_TEXT, small,
              settings683.audioEnabled ? L"音频：开启（点此静音）" : L"音频：静音（点此开启）");
    ui683_btn(dc, 120, 290, 390, 354, C683_CARD2, C683_AMBER, small, L"断开返回主页");
    ui683_btn(dc, 410, 290, 680, 354, C683_CARD2, C683_TEXT, small, L"停止并保存报告");
    ui683_btn(dc, 120, 370, 680, 418, C683_RED, C683_TEXT, small, L"退出程序");
}

static void ui683_paint_connecting(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 400, 60, C683_TEXT, big, L"正在连接 CarPlay");
    text(dc, 420, 16, 764, 60, C683_SUB, small,
         settings683.permanentMode ? L"正式常驻" : L"120 秒诊断");

    const C *title = L"正在准备连接…";
    const C *hint = L"请保留 SD 卡，连接时请勿拔线。";
    if (phase == PREPARE46) {
        title = (prepTickPhase46 == 2u) ? L"正在生成主机密钥与证书 (2/2)" : L"正在生成根密钥与熵源 (1/2)";
        hint = L"约需 10–15 秒，请稍候…";
    } else if (stopping23) {
        title = L"正在安全断开，请勿拔线";
        hint = L"等待系统释放 USB 与资源…";
    } else if (secondSeen23) {
        const Session20 *x = session20();
        if (x->after.step == 16u) {
            title = L"请在手机上点「信任」并输入密码";
            hint = L"保持数据线连接。";
        } else if (x->after.step == 25u) {
            title = L"正在建立 CarPlay 画面与音频";
            hint = L"若手机未自动切入，请解锁手机。";
        } else {
            title = L"正在与 iPhone 协商连接…";
        }
    } else if (waiting20) {
        title = L"等待 iPhone 自动重连…";
    } else {
        title = L"请接入已解锁的 iPhone";
        hint = L"如弹出驱动安装提示请点取消；手机点「信任」。";
    }
    fill(dc, 36, 92, 764, 340, C683_CARD);
    fill(dc, 36, 92, 764, 97, C683_ACCENT);
    text(dc, 60, 128, 740, 186, C683_ACCENT, big, title);
    text(dc, 60, 198, 740, 246, C683_TEXT, small, hint);
    if (note) text(dc, 60, 250, 740, 294, C683_AMBER, small, note);

    if (!settings683.permanentMode && !stopping23 && phase != PREPARE46) {
        U n = len;
        field(L"剩余时间  ", remaining);
        add(L"  秒");
        report[len] = 0;
        text(dc, 60, 292, 740, 330, C683_SUB, small, report + n);
        len = n;
    }

    ui683_btn(dc, 40, 390, 760, 456, C683_CARD2, C683_TEXT, big,
              phase == PREPARE46 ? L"正在生成临时密钥，请稍候…" :
              stopping23 ? L"正在结束，请等待…" : L"取消并返回主页");
}

static void ui683_paint_return(U dc, int is_saved) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 460, 60, C683_TEXT, big, is_saved ? L"报告已保存" : L"连接已结束");
    fill(dc, 36, 86, 764, 260, C683_CARD);
    fill(dc, 36, 86, 764, 91, clean ? C683_ACCENT : C683_AMBER);
    text(dc, 60, 118, 740, 174, clean ? C683_ACCENT : C683_AMBER, big,
         is_saved ? (dest + sizeof(USB) / 2 - 1) : L"可保存本次诊断报告到 SD 卡");
    text(dc, 60, 184, 740, 232, C683_TEXT, small,
         note ? note : verdict());
    if (!is_saved) {
        ui683_btn(dc, 40, 286, 760, 362, C683_ACCENT, C683_BG, big, L"保存报告到 SD 卡");
    }
    ui683_btn(dc, 40, 384, 388, 454, C683_CARD2, C683_TEXT, big, L"返回主页");
    ui683_btn(dc, 412, 384, 760, 454, C683_RED, C683_TEXT, big, L"退出程序");
}

static void ui681_paint(U dc) {
    if (!dc) return;
    SetBkMode(dc, 1);
    if (ui681.page == PAGE683_QUICK_MENU || ui681.menuOpen) {
        ui683_paint_quick_menu(dc);
        ui681.painted = 1u;
        Touch681 *t = ui681_link();
        if (t) M681(t, BarPaint)++;
        return;
    }
    if (ui681.page == PAGE683_CARPLAY && vid680_active()) {
        /* Fullscreen BHVidRenderer hardware overlay owns the entire 800x480 plane. */
        ui681.painted = 1u;
        return;
    }
    if (ui681.page == PAGE683_SETTINGS) {
        ui683_paint_settings(dc);
    } else if (phase == REMOVE || ui681.page == PAGE683_HOME) {
        ui683_paint_home(dc);
    } else if (phase == RETURN_DISK) {
        ui683_paint_return(dc, 0);
    } else if (phase == SAVED) {
        ui683_paint_return(dc, 1);
    } else {
        ui683_paint_connecting(dc);
    }
    ui681.painted = 1u;
}

static void ui681_redraw(void) {
    if (!ui681.h) return;
    U dc = GetDC(ui681.h);
    ui681.painted = 0u;
    if (dc) {
        ui681_paint(dc);
        ReleaseDC(ui681.h, dc);
    } else {
        InvalidateRect(ui681.h, 0, 0);
    }
}

static void ui681_uncapture(void) {
    U had = ui681.captured;
    ui681.owner = G681_NONE;
    ui681.captured = 0u;
    ui681.x = ui681.y = ui681.epoch = ui681.cfg = 0u;
    ui681.cornerTick = 0u;
    if (had && ui681.getCapture && ui681.getCapture() == ui681.h && ui681.releaseCapture) {
        ui681.releaseCapture();
    }
}

static void ui681_cancel(void) {
    Touch681 *t = ui681_link();
    if (t && ui681.owner == G681_PHONE) {
        M681(t, Cancel)++;
        t681_put(t, ui681.epoch, T681_CANCEL, ui681.x, ui681.y);
    }
    if (t && ui681.owner != G681_NONE && ui681.owner != G683_SWIPE_PEND && ui681.owner != G683_CORNER_HOLD) {
        M681(t, Cancelled)++;
    }
    ui681_uncapture();
    pressed = 0;
}

static void ui681_stopping(void) {
    if (ui681.closing) return;
    Touch681 *t = ui681_link();
    ui681.closing = 1u;
    if (t) M681(t, HeldStop) = (ui681.owner == G681_PHONE);
    ui681_cancel();
    if (t) t->closing = 1u;
    ui681_cut();
}

static void ui681_finish(void) {
    Touch681 *t = ui681_link();
    ui681_stopping();
    if (t) {
        U now = t681_ms(t);
        M681(t, CloseAt) = now;
        M681(t, UiClosed) = 1u;
        if (t->wire) M681(t, HeldWire) = 1u;
        if (M681(t, LastRenderAt)) t681_max(&M681(t, IdleMax), now - M681(t, LastRenderAt));
        for (U i = 0u; i < I681_COUNT; i++) inputResult681[i] = t->v[i];
    }
    if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
        vid680.ring->cfg683.menuOpens = ui681.menuOpens;
        vid680.ring->cfg683.menuResumes = ui681.menuResumes;
        cfgResult683 = vid680.ring->cfg683;
    }
    ui681.active = ui681.menuOpen = ui681.painted = 0u;
    ui681_cut();
}

static void ui683_open_menu(U h) {
    if (ui681.menuOpen || !vid680_active()) return;
    ui681_cancel();
    vid683_pause_overlay();
    ui681.menuOpen = 1u;
    ui681.page = PAGE683_QUICK_MENU;
    ui681.menuOpens++;
    if (vid680.ring) vid680.ring->cfg683.menuOpens = ui681.menuOpens;
    ui681_redraw();
    ui681_cut();
    (void)h;
}

static void ui683_close_menu(U h) {
    if (!ui681.menuOpen) return;
    ui681.menuOpen = 0u;
    ui681.page = PAGE683_CARPLAY;
    ui681.menuResumes++;
    if (vid680.ring) vid680.ring->cfg683.menuResumes = ui681.menuResumes;
    if (vid683_resume_overlay(h)) {
        vid683_re_present_last(h);
    }
    ui681_cut();
}

static void ui683_toggle_menu(U h) {
    if (!playing || !vid680_active()) return;
    if (ui681.menuOpen) ui683_close_menu(h);
    else ui683_open_menu(h);
}

static void ui681_poll(U h) {
    Touch681 *t = ui681_link();
    if (!t || ui681.closing) return;
    U before = GetTickCount();
    if (ui681.prevPoll) t681_max(&M681(t, UiGap), before - ui681.prevPoll);
    ui681.prevPoll = before;

    /* Check top-right 1.5 s long-press fallback while finger held in corner. */
    if (ui681.owner == G683_CORNER_HOLD && !ui681.menuOpen && ui681.cornerTick &&
        (U)(before - ui681.cornerTick) >= 1500u) {
        ui683_open_menu(h);
        return;
    }
    /* Promote top-edge hold (> 300 ms without swiping) into a normal CarPlay press. */
    if (ui681.owner == G683_SWIPE_PEND && !ui681.menuOpen &&
        (U)(before - ui681.swipeStartTick) >= 300u) {
        if (ui681_can_send(t) && t681_put(t, vid681Scene, T681_DOWN, ui681.swipeStartX, ui681.swipeStartY)) {
            M681(t, Down)++;
            if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
            ui681.owner = G681_PHONE;
            ui681.epoch = vid681Scene;
            ui681.cfg = vid681Config;
            ui681.x = ui681.swipeStartX;
            ui681.y = ui681.swipeStartY;
        } else {
            ui681.owner = G681_IGNORE;
        }
    }

    vid683_poll(h, ui681.menuOpen ? 1 : 0);
    if (ui681_link() != t || ui681.closing) return;
    t681_max(&M681(t, PollMax), GetTickCount() - before);
    if (!vid680_active()) return;

    if (!ui681.active) {
        ui681.active = 1u;
        ui681.page = PAGE683_CARPLAY;
        ui681_cancel();
        ui681_cut();
    } else if (ui681.owner == G681_PHONE &&
               (!ui681_can_send(t) || ui681.epoch != vid681Scene || ui681.cfg != vid681Config)) {
        ui681_cancel();
    }
}

static U ui683_hit_menu(int px, int py) {
    if (px < 120 || px >= 680) return 0u;
    if (py >= 132 && py < 194) return QM683_RESUME;
    if (py >= 210 && py < 274) return (px < 390) ? QM683_NIGHT : (px >= 410) ? QM683_AUDIO : 0u;
    if (py >= 290 && py < 354) return (px < 390) ? QM683_DISCONNECT : (px >= 410) ? QM683_REPORT : 0u;
    if (py >= 370 && py < 418) return QM683_EXIT;
    return 0u;
}

static U ui683_hit_home(int px, int py) {
    if (px >= 60 && px < 472 && py >= 294 && py < 384) return UI683_HOME_START;
    if (px >= 518 && px < 764) {
        if (py >= 78 && py < 180) return UI683_HOME_SETTINGS;
        if (py >= 196 && py < 298 && hasReport683) return UI683_HOME_REPORT;
        if (py >= 314 && py < 412) return UI683_HOME_EXIT;
    }
    return 0u;
}

static U ui683_hit_settings(int px, int py) {
    if (px >= 600 && px < 764 && py >= 18 && py < 62) return UI683_SET_BACK;
    if (py >= 88 && py < 192) {
        if (px >= 36 && px < 390) return UI683_SET_MODE;
        if (px >= 410 && px < 764) return UI683_SET_AUDIO;
    }
    if (py >= 208 && py < 312) {
        if (px >= 36 && px < 390) return UI683_SET_USBSZ;
        if (px >= 410 && px < 764) return UI683_SET_NIGHT;
    }
    if (py >= 328 && py < 432) {
        if (px >= 36 && px < 390) return UI683_SET_DECODE;
        if (px >= 410 && px < 764 && hasReport683) return UI683_SET_REPORT;
    }
    return 0u;
}

static U ui683_hit_return(int px, int py, int is_saved) {
    if (!is_saved && px >= 40 && px < 760 && py >= 286 && py < 362) return UI683_RET_SAVE;
    if (py >= 384 && py < 454) {
        if (px >= 40 && px < 388) return UI683_RET_HOME;
        if (px >= 412 && px < 760) return UI683_RET_EXIT;
    }
    return 0u;
}

static U ui683_hit_local(int px, int py) {
    if (ui681.menuOpen || ui681.page == PAGE683_QUICK_MENU) return ui683_hit_menu(px, py);
    if (ui681.page == PAGE683_SETTINGS) return ui683_hit_settings(px, py);
    if (phase == REMOVE || ui681.page == PAGE683_HOME) return ui683_hit_home(px, py);
    if (phase == RETURN_DISK) return ui683_hit_return(px, py, 0);
    if (phase == SAVED) return ui683_hit_return(px, py, 1);
    if (playing && px >= 40 && px < 760 && py >= 390 && py < 456) return UI683_CONN_CANCEL;
    return 0u;
}

static void ui683_handle_local(U h, U cmd) {
    if (cmd == QM683_RESUME) {
        ui683_close_menu(h);
        return;
    }
    if (cmd == QM683_NIGHT) {
        settings683.nightMode = settings683.nightMode ? 0u : 1u;
        ui683_sync_cfg(1);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_AUDIO) {
        settings683.audioEnabled = settings683.audioEnabled ? 0u : 1u;
        ui683_sync_cfg(0);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_DISCONNECT) {
        returnHomeAfterStop683 = 1u;
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 4); /* menuDisconnect */
        ui681_redraw();
        return;
    }
    if (cmd == QM683_REPORT) {
        returnHomeAfterStop683 = 0u;
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 5); /* menuReport */
        ui681_redraw();
        return;
    }
    if (cmd == QM683_EXIT) {
        returnHomeAfterStop683 = 2u; /* exit window once stopped */
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 6); /* menuExit */
        ui681_redraw();
        return;
    }
    if (cmd == UI683_HOME_START) {
        if (inventory(&empty) || empty.mass) {
            note = L"请移除 USB 存储设备，保留 SD 卡";
            ui681_redraw();
            return;
        }
        reconnect_reset683(h);
        return;
    }
    if (cmd == UI683_HOME_SETTINGS) {
        ui681.page = PAGE683_SETTINGS;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_HOME_REPORT || cmd == UI683_SET_REPORT) {
        if (hasReport683) {
            save_report683(h);
            ui681.page = PAGE683_SAVED;
            ui681_redraw();
        }
        return;
    }
    if (cmd == UI683_HOME_EXIT || cmd == UI683_RET_EXIT) {
        DestroyWindow(h);
        return;
    }
    if (cmd == UI683_SET_BACK || cmd == UI683_RET_HOME) {
        release_session_map683();
        phase = REMOVE;
        ui681.page = PAGE683_HOME;
        note = 0;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_MODE) {
        settings683.permanentMode = settings683.permanentMode ? 0u : 1u;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_AUDIO) {
        settings683.audioEnabled = settings683.audioEnabled ? 0u : 1u;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_USBSZ) {
        settings683.usbReadSize = (settings683.usbReadSize == 16384u) ? 8192u :
                                  (settings683.usbReadSize == 8192u)  ? 32768u : 16384u;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_NIGHT) {
        settings683.nightMode = settings683.nightMode ? 0u : 1u;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_DECODE) {
        settings683.asyncDecode = settings683.asyncDecode ? 0u : 1u;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_CONN_CANCEL) {
        returnHomeAfterStop683 = 1u;
        if (phase == PREPARE46) {
            finish12(h, L"stop");
            return;
        }
        tick20(h, 4);
        ui681_redraw();
        return;
    }
    if (cmd == UI683_RET_SAVE) {
        save_report683(h);
        ui681.page = PAGE683_SAVED;
        ui681_redraw();
        return;
    }
}

static int ui681_input(U h, U msg, U w, U l) {
    if (h) ui681.h = h;
    Touch681 *t = ui681_link();
    if (msg == 8u || msg == 0x1fu || msg == 0x215u || (msg == 24u && !w) ||
        (msg == 6u && !(w & 0xffffu))) {
        if (msg == 0x215u && !ui681.owner) return 0;
        if (msg == 8u || msg == 24u || msg == 6u) ui681.focused = 0u;
        if (t && ui681.owner == G681_PHONE) M681(t, Lost)++;
        ui681_cancel();
        ui681_cut();
        return 0;
    }
    if (msg == 7u || (msg == 6u && (w & 0xffffu)) || (msg == 24u && w)) {
        ui681.focused = 1u;
        return 0;
    }
    if (msg != 0x201u && msg != 0x200u && msg != 0x202u) return 0;
    if (ui681.msgValid && ui681.cutValid && (int)(ui681.msgTick - ui681.cutTick) < 0) {
        if (t) M681(t, Stale)++;
        return 1;
    }
    int px = (short)(l & 65535u), py = (short)(l >> 16);
    U lx = ui683_clamp(px, 799u), ly = ui683_clamp(py, 479u);

    /* Non-CarPlay or Quick Menu: route strictly to local UI buttons. */
    if (!ui681.active || ui681.menuOpen || !playing || phase != WAIT_PHONE) {
        if (msg == 0x201u) {
            ui681.owner = ui683_hit_local(px, py);
            if (!ui681.owner) ui681.owner = G681_IGNORE;
        } else if (msg == 0x202u) {
            U hit_id = ui683_hit_local(px, py);
            U down_id = ui681.owner;
            ui681.owner = G681_NONE;
            if (down_id >= 10u && hit_id == down_id) {
                ui683_handle_local(h, down_id);
            }
        }
        return 1;
    }

    if (!t) return 1;
    if (msg == 0x201u) M681(t, WinDown)++;
    else if (msg == 0x202u) M681(t, WinUp)++;
    else M681(t, WinMove)++;
    if (ui681.msgValid) {
        U age = GetTickCount() - ui681.msgTick;
        if ((int)age >= 0) t681_max(&M681(t, LagMax), age);
    }
    if (ui681.closing || !ui681.focused) {
        if (ui681.owner) ui681_cancel();
        return 1;
    }

    if (msg == 0x201u) {
        if (ui681.owner) ui681_cancel();
        if (px >= 736 && py >= 0 && py <= 64) {
            /* Top-right corner: watch for 1.5 s long-press while still letting short taps pass on UP. */
            ui681.owner = G683_CORNER_HOLD;
            ui681.swipeStartX = lx;
            ui681.swipeStartY = ly;
            ui681.cornerX = lx;
            ui681.cornerY = ly;
            ui681.cornerTick = GetTickCount();
            if (!ui681.cornerTick) ui681.cornerTick = 1u;
        } else if (py >= 0 && py <= 28) {
            /* Top-edge swipe down zone: defer DOWN until gesture resolves. */
            ui681.owner = G683_SWIPE_PEND;
            ui681.swipeStartX = lx;
            ui681.swipeStartY = ly;
            ui681.swipeStartTick = GetTickCount();
        } else {
            M681(t, Down)++;
            if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
            if (!ui681_can_send(t)) {
                M681(t, NotReady)++;
                ui681.owner = G681_IGNORE;
                return 1;
            }
            if (!t681_put(t, vid681Scene, T681_DOWN, lx, ly)) {
                ui681.owner = G681_IGNORE;
                return 1;
            }
            ui681.owner = G681_PHONE;
            ui681.epoch = vid681Scene;
            ui681.cfg = vid681Config;
            ui681.x = lx;
            ui681.y = ly;
        }
        if (ui681.setCapture && ui681.getCapture && ui681.releaseCapture) {
            ui681.setCapture(h);
            if (ui681.owner && ui681.getCapture() == h) {
                ui681.captured = 1u;
                M681(t, Capture)++;
            }
        }
        return 1;
    }

    if (!ui681.owner) return 1;
    if (ui681.owner == G683_CORNER_HOLD) {
        int sdx = (int)lx - (int)ui681.cornerX;
        int sdy = (int)ly - (int)ui681.cornerY;
        int dx = sdx < 0 ? -sdx : sdx;
        int dy = sdy < 0 ? -sdy : sdy;
        if (msg == 0x200u) {
            if (sdy >= 80 && (int)ui681.cornerY <= 28 && dx < sdy) {
                ui683_open_menu(h);
                return 1;
            }
            if (dx > 32 || dy > 32) {
                ui681.cornerTick = 0u;
                if (ui681_can_send(t) && t681_put(t, vid681Scene, T681_DOWN, ui681.cornerX, ui681.cornerY)) {
                    M681(t, Down)++;
                    if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
                    ui681.owner = G681_PHONE;
                    ui681.epoch = vid681Scene;
                    ui681.cfg = vid681Config;
                    ui681.x = lx;
                    ui681.y = ly;
                    M681(t, Move)++;
                    t681_put(t, ui681.epoch, T681_MOVE, lx, ly);
                } else {
                    ui681.owner = G681_IGNORE;
                }
            }
            return 1;
        }
        /* Released before 1.5 s: forward as a normal tap at top-right. */
        U sx = ui681.cornerX, sy = ui681.cornerY;
        ui681_uncapture();
        if (ui681_can_send(t)) {
            M681(t, Down)++;
            if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
            if (t681_put(t, vid681Scene, T681_DOWN, sx, sy)) {
                M681(t, Up)++;
                t681_put(t, vid681Scene, T681_UP, lx, ly);
            }
        }
        return 1;
    }

    if (ui681.owner == G683_SWIPE_PEND) {
        int dx = (int)lx - (int)ui681.swipeStartX;
        int dy = (int)ly - (int)ui681.swipeStartY;
        if (dx < 0) dx = -dx;
        if (msg == 0x200u) {
            if (dy >= 80 && dx < dy) {
                ui683_open_menu(h);
                return 1;
            }
            if (dx > 24 || dy < -12) {
                if (ui681_can_send(t) && t681_put(t, vid681Scene, T681_DOWN, ui681.swipeStartX, ui681.swipeStartY)) {
                    M681(t, Down)++;
                    if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
                    ui681.owner = G681_PHONE;
                    ui681.epoch = vid681Scene;
                    ui681.cfg = vid681Config;
                    ui681.x = lx;
                    ui681.y = ly;
                    M681(t, Move)++;
                    t681_put(t, ui681.epoch, T681_MOVE, lx, ly);
                } else {
                    ui681.owner = G681_IGNORE;
                }
            }
            return 1;
        }
        /* Released without swiping down >= 80 px: forward normal tap to CarPlay. */
        U sx = ui681.swipeStartX, sy = ui681.swipeStartY;
        ui681_uncapture();
        if (ui681_can_send(t)) {
            M681(t, Down)++;
            if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
            if (t681_put(t, vid681Scene, T681_DOWN, sx, sy)) {
                M681(t, Up)++;
                t681_put(t, vid681Scene, T681_UP, lx, ly);
            }
        }
        return 1;
    }

    if (ui681.owner == G681_PHONE) {
        if (!ui681_can_send(t) || ui681.epoch != vid681Scene || ui681.cfg != vid681Config) {
            ui681_cancel();
            return 1;
        }
        if (msg == 0x200u) {
            M681(t, Move)++;
            ui681.x = lx;
            ui681.y = ly;
            t681_put(t, ui681.epoch, T681_MOVE, lx, ly);
            return 1;
        }
        M681(t, Up)++;
        t681_put(t, ui681.epoch, T681_UP, lx, ly);
        ui681_uncapture();
        return 1;
    }

    if (msg == 0x202u) ui681_uncapture();
    return 1;
}

static void ui681_report(void) {
#define I681_LINE(row, a, b, c, d, e, f, g, h) \
    add(L"lwI681" L## #row L"="); \
    for (U i = 0u; i < 8u; i++) { if (i) put(','); field(L"", inputResult681[I681_##a + i]); } \
    add(L"\r\n");
    T681_ROWS(I681_LINE)
#undef I681_LINE
    field(L"lwA683Menu=", cfgResult683.menuOpens);
    field(L",", cfgResult683.menuResumes);
    field(L",", cfgResult683.asyncDecOk);
    field(L",", cfgResult683.asyncDrops);
    field(L",", cfgResult683.waveOpenOk);
    field(L",", cfgResult683.waveOpenErr);
    field(L",", cfgResult683.waveBufsOut);
    field(L",", cfgResult683.waveUnderruns);
    field(L",", cfgResult683.audDuckEvents);
    add(L"\r\n");
}

#endif
