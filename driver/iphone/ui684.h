#ifndef UI684_H
#define UI684_H

/* Simplified car-owner 800x480 Home, Settings, Advanced Debug, Fullscreen 1:1 CarPlay touch,
   and resistive-screen-proof Quick Menu for CEProbe 6.84 SD:
   - Default dark CarPlay appearance (nightMode = 1) & fast decode (skipDeblock = 1)
   - Persistent pairing status + one-tap "忘记已配对手机"
   - Quick Menu triggers: top-right triple-tap (x>=680, y<=100, 3 taps in 2 s),
     top-right 1.0 s hold, wide top swipe-down (y<=72, dy>=60, dx<=120, NO 300 ms cancel),
     ESC key, plus verified report save on unexpected second callback completion. */

static void tick20(U, int);
static void start12(U);
static void finish12(U, const C *);
static void save_report683(U);
static void release_session_map683(void);
static void reconnect_reset683(U);
static Session20 *session20(void);
static const C *verdict(void);
static U waiting20, firstSeen23, secondSeen23, stopping23;
static void ui683_handle_local(U, U);

enum {
    PAGE683_HOME = 0,
    PAGE683_SETTINGS,
    PAGE684_ADVANCED,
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
#ifdef NEXT695
    QM695_HIDE_OEM,
    QM695_OEM_BT,
#endif
    /* Home targets */
    UI683_HOME_START = 20,
    UI683_HOME_SETTINGS,
    UI683_HOME_REPORT,
    UI683_HOME_EXIT,
    /* Main Settings targets */
    UI683_SET_BACK = 30,
    UI683_SET_AUDIO,
    UI683_SET_NIGHT,
    UI684_SET_PAIR,
#ifdef NEXT687
    UI687_SET_RES,
#endif
#ifdef NEXT688
    UI688_SET_AUDPROF,
    UI688_SET_BEEP,
    UI688_CONN_SETTINGS,
#endif
    UI683_SET_REPORT,
    UI684_SET_ADV,
    /* Advanced Debug targets */
    UI684_ADV_BACK = 40,
    UI683_SET_MODE,
    UI684_ADV_FASTDEC,
    UI683_SET_DECODE,
    UI683_SET_USBSZ,
#ifdef NEXT693
    UI693_ADV_AUTOSTART,
#endif
#ifdef NEXT695
    UI695_ADV_STANDBY,
#endif
    /* Connecting / Return targets */
    UI683_CONN_CANCEL = 50,
#ifdef NEXT695
    UI695_CONN_OEM_BT,
    UI695_CONN_HIDE,
#endif
    UI683_RET_SAVE = 60,
    UI683_RET_HOME,
    UI683_RET_EXIT
};

typedef struct {
    U permanentMode; /* 1 = permanent normal use, 0 = 120 s diagnostic */
    U audioEnabled;  /* 1 = on, 0 = off */
    U usbReadSize;   /* 16384 (default), 8192, or 32768 */
    U nightMode;     /* 1 = dark (default), 0 = light */
    U asyncDecode;   /* 1 = background worker thread, 0 = sync main thread */
    U skipDeblock;   /* 1 = fast smooth mode (default), 0 = standard deblock */
#ifdef NEXT687
    U videoResMode;  /* 0 = 800x480, 1 = 640x384, 2 = 480x288 */
    U tcpBpEnabled;  /* 1 = TCP 7003 window backpressure on */
#endif
#ifdef NEXT688
    U audioProfile;  /* 0 = CCPA wired PCM, 1 = compat 48kHz 0xC3FC */
#endif
#ifdef NEXT693
    U autoStartZero; /* 0 = 3s default countdown, 1 = 0s instant auto-start CarPlay */
#endif
#ifdef NEXT695
    U standbyMode;   /* 1 = silent background standby + USB/BT auto-wake (default), 0 = normal UI */
#endif
} Settings683;

#ifdef NEXT696
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 0u, 1u, 2u, 1u, 1u, 1u, 1u };
#include "cfg688_store.h"
#elif defined(NEXT695)
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 0u, 1u, 2u, 1u, 0u, 1u, 1u };
#include "cfg688_store.h"
#elif defined(NEXT694)
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 0u, 1u, 2u, 1u, 0u, 0u };
#include "cfg688_store.h"
#elif defined(NEXT693)
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 0u, 1u, 1u, 1u, 0u, 0u };
#include "cfg688_store.h"
#elif defined(NEXT692)
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 0u, 1u, 1u, 1u, 0u };
#include "cfg688_store.h"
#elif defined(NEXT691)
static Settings683 settings683 = { 1u, 1u, 32768u, 1u, 0u, 1u, 1u, 1u, 0u };
#include "cfg688_store.h"
#elif defined(NEXT688)
static Settings683 settings683 = { 1u, 1u, 8192u, 1u, 1u, 1u, 1u, 1u, 0u };
#include "cfg688_store.h"
#elif defined(NEXT687)
static Settings683 settings683 = { 1u, 1u, 8192u, 1u, 1u, 1u, 0u, 1u };
#else
static Settings683 settings683 = { 1u, 1u, 16384u, 1u, 1u, 1u };
#endif
static U hasReport683, savedReportLen683, savedReportClean683;
static U returnHomeAfterStop683;
enum { AUTO_HOME_TIMER684 = 4u, AUTO_HOME_MS684 = 3000u };
static U autoHome684, autoSince684, menuSave684;
#ifdef NEXT693
enum { AUTO_START_TIMER684 = 5u, AUTO_START_MS684 = 3000u };
#elif defined(NEXT688)
enum { AUTO_START_TIMER684 = 5u, AUTO_START_MS684 = 1500u };
#else
enum { AUTO_START_TIMER684 = 5u, AUTO_START_MS684 = 3000u };
#endif
static U autoStart684, startSince684;
#ifdef NEXT695
enum { STANDBY_TIMER695 = 6u, STANDBY_MS695 = 250u };
static U ui695Hidden, ui695PrevPhone, ui695PrevVidActive, ui695PrevFgWasBt;
static U ui695AllowOemBtOnce, ui695UserHiddenSession, ui695SeenWakeSeq;
static U ui695LastBtHwnd, ui695RearmPending, ui695RearmAt, ui695RearmTries;
static U ui695UsbAutoWakes, ui695BtAutoWakes;
static U (*ui695GetFg)(void);
static U (*ui695SetFg)(U);
static int (*ui695GetCls)(U, C *, int);
static int (*ui695GetTxt)(U, C *, int);
static U (*ui695FindWnd)(const C *, const C *);
static U ui695ApisResolved;
static void ui695_hide_to_standby(U h, U open_oem_bt);
static void ui695_wake_to_foreground(U h);
static void ui695_standby_tick(U h);
static void ui695_after_create(U h);
#endif
#ifdef NEXT696
static U ui696BootRegPreExisting, ui696BootFileInstalled, ui696BootRegInstalled;
static U ui696BootFlushed, ui696BootLastErr, ui696BootApisResolved;
static int (*ui696RegOpen)(U, const C *, U, U, U *);
static int (*ui696RegQuery)(U, const C *, U *, U *, void *, U *);
static int (*ui696RegSet)(U, const C *, U, U, const void *, U);
static int (*ui696RegDel)(U, const C *);
static int (*ui696RegFlush)(U);
static int (*ui696RegClose)(U);
static U (*ui696GetAttr)(const C *);
static int (*ui696DelFile)(const C *);
static U ui696DownX, ui696DownY, ui696DownTick, ui696Dragging;
static U ui696SmoothX, ui696SmoothY, ui696LocalDownX, ui696LocalDownY;
static U ui696TapSnaps, ui696MoveSuppressed, ui696LiftClamps;
static int ui696_iabs(int v) { return v < 0 ? -v : v; }
static void ui696_sync_boot_autostart(U enable);
static void ui696_probe_preexisting_boot(void);
#endif

typedef struct {
    U h, owner, x, y, epoch, cfg, active, closing, focused;
    U captured, painted, drawState, cutTick, cutValid, msgTick, msgValid, prevPoll;
    U page, menuOpen, swipeStartX, swipeStartY, swipeStartTick;
    U cornerTick, cornerX, cornerY;
    U cornerTapCount, cornerTapStart;
    U menuOpens, menuResumes;
    U tripleTapMenus, swipeMenus;
    U (*setCapture)(U);
    U (*getCapture)(void);
    U (*releaseCapture)(void);
} TouchUi683;

static TouchUi683 ui681;
static U inputResult681[I681_COUNT];
static Cfg683 cfgResult683;
static Cfg684 cfgResult684;
#ifdef NEXT687
static Cfg687 cfgResult687;
#endif
#ifdef NEXT688
static Cfg688 cfgResult688;
#endif

#define C683_BG      RGB(11, 16, 24)
#define C683_CARD    RGB(22, 31, 44)
#define C683_CARD2   RGB(29, 41, 58)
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
    Cfg684 *c4 = &vid680.ring->cfg684;
    c->permanentMode = settings683.permanentMode ? 1u : 0u;
    c->audioEnabled  = settings683.audioEnabled ? 1u : 0u;
    c->usbReadSize   = settings683.usbReadSize;
    c->nightModeReq  = settings683.nightMode ? 1u : 0u;
    if (bump_night) c->nightModeGen++;
    c->asyncDecode   = settings683.asyncDecode ? 1u : 0u;
    c4->skip_deblock = settings683.skipDeblock ? 1u : 0u;
    c4->pair_saved   = pairSaved684 ? 1u : 0u;
    c4->pair_wrote   = pairWrote684 ? 1u : 0u;
    c4->pair_wiped   = pairWiped684 ? 1u : 0u;
#ifdef NEXT687
    {
        Cfg687 *c7 = &vid680.ring->cfg687;
#ifdef NEXT694
        c7->video_res_mode = settings683.videoResMode <= 3u ? settings683.videoResMode : 0u;
#else
        c7->video_res_mode = settings683.videoResMode <= 2u ? settings683.videoResMode : 0u;
#endif
        c7->tcp_bp_enabled = settings683.tcpBpEnabled ? 1u : 0u;
    }
#endif
#ifdef NEXT688
    {
        Cfg688 *c8 = &vid680.ring->cfg688;
        c8->audio_profile = settings683.audioProfile <= 1u ? settings683.audioProfile : 0u;
        c8->beep_count = aud688BeepCount;
        c8->beep_last_err = aud688BeepLastErr;
        c8->cfg_loaded = cfg688Loaded;
        c8->cfg_saved = cfg688Saved;
    }
#endif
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
    vid680_wipe_mem(&cfgResult684, sizeof(cfgResult684));
#ifdef NEXT687
    vid680_wipe_mem(&cfgResult687, sizeof(cfgResult687));
#endif
#ifdef NEXT688
    vid680_wipe_mem(&cfgResult688, sizeof(cfgResult688));
#endif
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
#ifdef NEXT697
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.97  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.97  ·  480×288  ·  SD" :
         settings683.videoResMode == 3u ? L"6.97  ·  400×240  ·  SD" :
                                          L"6.97  ·  800×480  ·  SD");
#elif defined(NEXT696)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.96  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.96  ·  480×288  ·  SD" :
         settings683.videoResMode == 3u ? L"6.96  ·  400×240  ·  SD" :
                                          L"6.96  ·  800×480  ·  SD");
#elif defined(NEXT695)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.95  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.95  ·  480×288  ·  SD" :
         settings683.videoResMode == 3u ? L"6.95  ·  400×240  ·  SD" :
                                          L"6.95  ·  800×480  ·  SD");
#elif defined(NEXT694)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.94  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.94  ·  480×288  ·  SD" :
         settings683.videoResMode == 3u ? L"6.94  ·  400×240  ·  SD" :
                                          L"6.94  ·  800×480  ·  SD");
#elif defined(NEXT693)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.93  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.93  ·  480×288  ·  SD" :
         settings683.videoResMode == 3u ? L"6.93  ·  400×240  ·  SD" :
                                          L"6.93  ·  800×480  ·  SD");
#elif defined(NEXT688)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.88  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.88  ·  480×288  ·  SD" :
                                          L"6.88  ·  800×480  ·  SD");
#elif defined(NEXT687)
    text(dc, 380, 16, 764, 60, C683_SUB, small,
         settings683.videoResMode == 1u ? L"6.87  ·  640×384  ·  SD" :
         settings683.videoResMode == 2u ? L"6.87  ·  480×288  ·  SD" :
                                          L"6.87  ·  800×480  ·  SD");
#elif defined(NEXT686)
    text(dc, 380, 16, 764, 60, C683_SUB, small, L"6.86  ·  480×288  ·  SD");
#elif defined(NEXT685)
    text(dc, 380, 16, 764, 60, C683_SUB, small, L"6.85  ·  800×480  ·  SD");
#else
    text(dc, 380, 16, 764, 60, C683_SUB, small, L"6.84  ·  800×480  ·  SD");
#endif

    fill(dc, 36, 78, 496, 412, C683_CARD);
    fill(dc, 36, 78, 496, 83, C683_ACCENT);
    text(dc, 60, 102, 472, 148, C683_TEXT, big, L"有线 CarPlay 准备就绪");
    text(dc, 60, 152, 472, 192, pairSaved684 ? C683_ACCENT : C683_AMBER, small,
#ifdef NEXT693
         autoStart684 ? L"3 秒后自动等待插线 · 触屏可取消" :
#elif defined(NEXT688)
         autoStart684 ? L"1.5 秒后自动等待插线 · 触屏可取消" :
#else
         autoStart684 ? L"3 秒后自动等待插线 · 触屏可取消" :
#endif
         pairSaved684 ? L"已记住手机 · 点开始后按提示插线" : L"首次连接需在手机点「信任」");
    text(dc, 60, 196, 472, 232, C683_SUB, small,
         settings683.audioEnabled ?
             (settings683.nightMode ? L"声音：开启   ·   外观：深色" : L"声音：开启   ·   外观：浅色") :
             (settings683.nightMode ? L"声音：关闭   ·   外观：深色" : L"声音：关闭   ·   外观：浅色"));
    text(dc, 60, 234, 472, 270, C683_SUB, small,
         settings683.skipDeblock ? L"流畅模式：开启   ·   拔线自动返回" : L"标准画质：开启   ·   拔线自动返回");
    ui683_btn(dc, 60, 294, 472, 384, C683_ACCENT, C683_BG, big, L"开始连接 CarPlay");

    ui683_btn(dc, 518, 78, 764, 180, C683_CARD2, C683_TEXT, big, L"设置");
    ui683_btn(dc, 518, 196, 764, 298, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出诊断报告" : L"暂无新报告");
    ui683_btn(dc, 518, 314, 764, 412, RGB(70, 34, 36), C683_TEXT, big, L"退出程序");

    text(dc, 36, 426, 764, 466, C683_SUB, small,
         note ? note : L"投屏中退出：连点右上角 3 次  /  顶部下滑  /  直接拔线自动返回");
}

static void ui683_paint_settings(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 420, 60, C683_TEXT, big, L"设置");
    ui683_btn(dc, 600, 18, 764, 62, C683_CARD2, C683_TEXT, small, L"返回主页");

#ifdef NEXT688
    ui683_btn(dc, 36, 76, 390, 152, C683_CARD, C683_TEXT, small,
              settings683.audioEnabled ? L"车机声音：开启" : L"车机声音：已关闭");
    ui683_btn(dc, 410, 76, 764, 152, C683_CARD, C683_TEXT, small,
              settings683.nightMode ? L"CarPlay 外观：深色（推荐）" : L"CarPlay 外观：浅色");

    ui683_btn(dc, 36, 164, 390, 240, C683_CARD, C683_ACCENT, small,
#ifdef NEXT693
              settings683.videoResMode == 1u ? L"画面分辨率：640×384（均衡）" :
              settings683.videoResMode == 2u ? L"画面分辨率：480×288（流畅）" :
              settings683.videoResMode == 3u ? L"画面分辨率：400×240（极速）" :
                                               L"画面分辨率：800×480（清晰）");
#else
              settings683.videoResMode == 1u ? L"画面分辨率：640×384（均衡）" :
              settings683.videoResMode == 2u ? L"画面分辨率：480×288（极速）" :
                                               L"画面分辨率：800×480（清晰）");
#endif
    ui683_btn(dc, 410, 164, 764, 240, C683_CARD, C683_ACCENT, small,
#ifdef NEXT696
              settings683.audioProfile == 0u ? L"音频方案：A 有线PCM" :
                                               L"音频方案：B 蓝牙音频（默认高帧率）");
#elif defined(NEXT689)
              settings683.audioProfile == 0u ? L"音频方案：A 有线PCM（推荐）" :
                                               L"音频方案：B 蓝牙音频（高帧率）");
#else
              settings683.audioProfile == 0u ? L"音频方案：A 有线PCM（推荐）" :
                                               L"音频方案：B 兼容48kHz");
#endif

    ui683_btn(dc, 36, 252, 390, 328, C683_CARD2, C683_ACCENT, small,
              L"测试车机喇叭（播放提示音）");
    ui683_btn(dc, 410, 252, 764, 328, C683_CARD, pairSaved684 ? C683_AMBER : C683_SUB, small,
              pairSaved684 ? L"已记住手机（点此忘记）" : L"已配对手机：未保存");

    ui683_btn(dc, 36, 340, 390, 416, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出上次诊断报告" : L"暂无可导出报告");
    ui683_btn(dc, 410, 340, 764, 416, C683_CARD2, C683_SUB, small,
              L"高级调试设置  ▶");
    text(dc, 36, 428, 764, 468, C683_SUB, small,
         note ? note : L"修改自动保存到 SD 卡；保持主机端线不动，仅插拔手机端即可连接");
#elif defined(NEXT687)
    ui683_btn(dc, 36, 82, 390, 174, C683_CARD, C683_TEXT, small,
              settings683.audioEnabled ? L"车机声音：开启" : L"车机声音：已关闭");
    ui683_btn(dc, 410, 82, 764, 174, C683_CARD, C683_TEXT, small,
              settings683.nightMode ? L"CarPlay 外观：深色（推荐）" : L"CarPlay 外观：浅色");

    ui683_btn(dc, 36, 188, 390, 280, C683_CARD, C683_ACCENT, small,
              settings683.videoResMode == 1u ? L"画面分辨率：640×384（均衡）" :
              settings683.videoResMode == 2u ? L"画面分辨率：480×288（极速）" :
                                               L"画面分辨率：800×480（清晰）");
    ui683_btn(dc, 410, 188, 764, 280, C683_CARD, pairSaved684 ? C683_AMBER : C683_SUB, small,
              pairSaved684 ? L"已记住手机（点此忘记）" : L"已配对手机：未保存");

    ui683_btn(dc, 36, 294, 390, 386, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出上次诊断报告" : L"暂无可导出报告");
    ui683_btn(dc, 410, 294, 764, 386, C683_CARD2, C683_SUB, small,
              L"高级调试设置  ▶");
    text(dc, 36, 418, 764, 464, C683_SUB, small,
         note ? note : L"分辨率修改将在下次连接 CarPlay 时生效；忘记手机后需重新「信任」");
#else
    ui683_btn(dc, 36, 88, 390, 196, C683_CARD, C683_TEXT, small,
              settings683.audioEnabled ? L"车机声音：开启" : L"车机声音：已关闭");
    ui683_btn(dc, 410, 88, 764, 196, C683_CARD, C683_TEXT, small,
              settings683.nightMode ? L"CarPlay 外观：深色（推荐）" : L"CarPlay 外观：浅色");

    ui683_btn(dc, 36, 214, 390, 322, C683_CARD, pairSaved684 ? C683_AMBER : C683_SUB, small,
              pairSaved684 ? L"已记住手机（点此忘记）" : L"已配对手机：未保存");
    ui683_btn(dc, 410, 214, 764, 322, hasReport683 ? C683_CARD2 : C683_CARD,
              hasReport683 ? C683_AMBER : C683_SUB, small,
              hasReport683 ? L"导出上次诊断报告" : L"暂无可导出报告");

    ui683_btn(dc, 36, 340, 764, 424, C683_CARD2, C683_SUB, small,
              L"高级调试设置  ▶   （一般无需修改）");
    text(dc, 36, 438, 764, 472, C683_SUB, small,
         note ? note : L"忘记手机后，下次连接需重新在 iPhone 上点一次「信任」");
#endif
}

static void ui684_paint_advanced(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_AMBER);
    text(dc, 52, 16, 420, 60, C683_TEXT, big, L"高级调试设置");
    ui683_btn(dc, 600, 18, 764, 62, C683_CARD2, C683_TEXT, small, L"返回设置");

#ifdef NEXT695
    ui683_btn(dc, 36, 82, 390, 174, C683_CARD, C683_TEXT, small,
              settings683.permanentMode ? L"运行模式：常驻（拔线退出）" : L"运行模式：120 秒诊断");
    ui683_btn(dc, 410, 82, 764, 174, C683_CARD, C683_TEXT, small,
              settings683.skipDeblock ? L"画面加速：快速流畅（推荐）" : L"画面加速：标准画质（db=0）");
    ui683_btn(dc, 36, 188, 390, 280, C683_CARD, C683_SUB, small,
#ifdef NEXT696
              ui696BootRegInstalled ? L"点火自启：已登记（点此移除）" : L"点火自启：未登记（点此安装）");
#else
              L"解码线程：单核主线程（已锁定）");
#endif
    ui683_btn(dc, 410, 188, 764, 280, C683_CARD, C683_TEXT, small,
              settings683.usbReadSize == 8192u ? L"USB 传输块：8 KB" : L"USB 传输块：16 KB（推荐）");
    ui683_btn(dc, 36, 294, 390, 386, C683_CARD, C683_ACCENT, small,
              settings683.autoStartZero ? L"自动开始：0 秒立即（默认）" :
                                          L"自动开始：3 秒倒计时");
    ui683_btn(dc, 410, 294, 764, 386, C683_CARD, settings683.standbyMode ? C683_ACCENT : C683_AMBER, small,
              settings683.standbyMode ? L"后台待命（插线/蓝牙键）：开启" :
                                        L"后台待命（插线/蓝牙键）：关闭");
    text(dc, 36, 410, 764, 462, C683_SUB, small,
         note ? note : L"修改自动保存到 SD 卡；后台待命支持插线直开与方向盘蓝牙键秒切");
#elif defined(NEXT693)
    ui683_btn(dc, 36, 82, 390, 174, C683_CARD, C683_TEXT, small,
              settings683.permanentMode ? L"运行模式：常驻（拔线退出）" : L"运行模式：120 秒诊断");
    ui683_btn(dc, 410, 82, 764, 174, C683_CARD, C683_TEXT, small,
              settings683.skipDeblock ? L"画面加速：快速流畅（推荐）" : L"画面加速：标准画质（db=0）");
    ui683_btn(dc, 36, 188, 390, 280, C683_CARD, C683_TEXT, small,
              settings683.asyncDecode ? L"解码线程：后台异步" : L"解码线程：主线程兼容（推荐）");
    ui683_btn(dc, 410, 188, 764, 280, C683_CARD, C683_TEXT, small,
              settings683.usbReadSize == 8192u ? L"USB 传输块：8 KB" : L"USB 传输块：16 KB（推荐）");
    ui683_btn(dc, 36, 294, 764, 386, C683_CARD, C683_ACCENT, small,
              settings683.autoStartZero ? L"自动开始 CarPlay：0 秒立即开始" :
                                          L"自动开始 CarPlay：3 秒倒计时（默认）");
    text(dc, 36, 410, 764, 462, C683_SUB, small,
         L"仅在排查异常时调整；修改自动保存到 SD 卡，下次连接或启动时生效");
#else
    ui683_btn(dc, 36, 98, 390, 218, C683_CARD, C683_TEXT, small,
              settings683.permanentMode ? L"运行模式：常驻（拔线退出）" : L"运行模式：120 秒诊断");
    ui683_btn(dc, 410, 98, 764, 218, C683_CARD, C683_TEXT, small,
              settings683.skipDeblock ? L"画面加速：快速流畅（推荐）" : L"画面加速：标准画质");
    ui683_btn(dc, 36, 240, 390, 360, C683_CARD, C683_TEXT, small,
#ifdef NEXT691
              settings683.asyncDecode ? L"解码线程：后台异步" : L"解码线程：主线程兼容（推荐）");
#else
              settings683.asyncDecode ? L"解码线程：后台异步（推荐）" : L"解码线程：主线程兼容");
#endif
    ui683_btn(dc, 410, 240, 764, 360, C683_CARD, C683_TEXT, small,
#ifdef NEXT692
              settings683.usbReadSize == 8192u  ? L"USB 传输块：8 KB" :
                                                  L"USB 传输块：16 KB（推荐）");
#elif defined(NEXT691)
              settings683.usbReadSize == 32768u ? L"USB 传输块：32 KB（推荐）" :
              settings683.usbReadSize == 8192u  ? L"USB 传输块：8 KB" :
                                                  L"USB 传输块：16 KB");
#elif defined(NEXT687)
              settings683.usbReadSize == 8192u  ? L"USB 传输块：8 KB（推荐）" :
              settings683.usbReadSize == 32768u ? L"USB 传输块：32 KB" :
                                                  L"USB 传输块：16 KB");
#else
              settings683.usbReadSize == 8192u  ? L"USB 传输块：8 KB" :
              settings683.usbReadSize == 32768u ? L"USB 传输块：32 KB" :
                                                  L"USB 传输块：16 KB（默认）");
#endif

    text(dc, 36, 404, 764, 456, C683_SUB, small,
         L"仅在排查异常时调整；修改将在下次连接时生效");
#endif
}

static void ui683_paint_quick_menu(U dc) {
#ifdef NEXT695
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 90, 32, 710, 448, C683_CARD);
    fill(dc, 90, 32, 710, 38, C683_ACCENT);
    text(dc, 120, 46, 680, 92, C683_TEXT, big, L"CarPlay 快捷菜单");

    ui683_btn(dc, 120, 102, 680, 160, C683_ACCENT, C683_BG, big, L"继续 CarPlay");
    ui683_btn(dc, 120, 170, 390, 226, C683_CARD2, C683_TEXT, small,
              settings683.nightMode ? L"外观：深色（切浅色）" : L"外观：浅色（切深色）");
    ui683_btn(dc, 410, 170, 680, 226, C683_CARD2, C683_TEXT, small,
              settings683.audioEnabled ? L"声音：开启（切静音）" : L"声音：静音（切开启）");
    ui683_btn(dc, 120, 236, 390, 292, C683_CARD2, C683_ACCENT, small, L"返回原车（后台保持）");
    ui683_btn(dc, 410, 236, 680, 292, C683_CARD2, C683_TEXT, small, L"打开原车蓝牙");
    ui683_btn(dc, 120, 302, 390, 358, C683_CARD2, C683_AMBER, small, L"断开返回主页");
    ui683_btn(dc, 410, 302, 680, 358, C683_CARD2, C683_TEXT, small, L"停止并保存报告");
    ui683_btn(dc, 120, 368, 680, 424, C683_RED, C683_TEXT, small, L"彻底退出程序");
#else
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 90, 46, 710, 434, C683_CARD);
    fill(dc, 90, 46, 710, 52, C683_ACCENT);
    text(dc, 120, 66, 680, 114, C683_TEXT, big, L"CarPlay 快捷菜单");

    ui683_btn(dc, 120, 132, 680, 194, C683_ACCENT, C683_BG, big, L"继续 CarPlay");
    ui683_btn(dc, 120, 210, 390, 274, C683_CARD2, C683_TEXT, small,
              settings683.nightMode ? L"外观：深色（切浅色）" : L"外观：浅色（切深色）");
    ui683_btn(dc, 410, 210, 680, 274, C683_CARD2, C683_TEXT, small,
              settings683.audioEnabled ? L"声音：开启（切静音）" : L"声音：静音（切开启）");
    ui683_btn(dc, 120, 290, 390, 354, C683_CARD2, C683_AMBER, small, L"断开返回主页");
    ui683_btn(dc, 410, 290, 680, 354, C683_CARD2, C683_TEXT, small, L"停止并保存报告");
    ui683_btn(dc, 120, 370, 680, 418, C683_RED, C683_TEXT, small, L"退出程序");
#endif
}

static void ui683_paint_connecting(U dc) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 400, 60, C683_TEXT, big, L"正在连接 CarPlay");
    text(dc, 420, 16, 764, 60, C683_SUB, small,
         pairSaved684 ? L"快速重连" : (settings683.permanentMode ? L"首次配对" : L"120 秒诊断"));

    const C *title = L"正在准备连接…";
    const C *hint = L"请保留 SD 卡，连接时请勿拔线。";
    if (phase == PREPARE46) {
        title = (prepTickPhase46 == 2u) ? L"首次配对：生成证书 (2/2)" : L"首次配对：生成密钥 (1/2)";
        hint = L"仅首次需要约 10–15 秒，以后自动记住手机";
    } else if (stopping23) {
        title = L"正在安全断开，请勿拔线";
        hint = L"等待系统释放 USB 与资源…";
    } else if (secondSeen23
#ifdef NEXT688
               || (snap && session20()->directCfg6_688)
#endif
    ) {
        const Session20 *x = session20();
        U stp = secondSeen23 ? x->after.step : x->first.step;
        if (stp == 16u) {
            title = L"请在手机上点「信任」并输入密码";
            hint = L"点一次后以后将自动连接，无需重复信任。";
        } else if (stp == 25u) {
            title = L"正在建立 CarPlay 画面与音频";
            hint = L"若手机未自动切入，请解锁手机。";
        } else if (pairSaved684) {
            title = L"正在使用已保存配对自动重连…";
        } else {
            title = L"正在与 iPhone 协商连接…";
        }
    } else if (waiting20) {
        title = L"等待 iPhone 自动重连…";
    } else {
        title = L"请接入已解锁的 iPhone";
#ifdef NEXT688
        hint = pairSaved684 ? L"保持主机端数据线不动，仅插拔手机端即可自动进入 CarPlay。" :
                              L"保持主机端数据线不动，仅插拔手机端；手机点一次「信任」。";
#else
        hint = pairSaved684 ? L"已记住手机，接入后自动进入 CarPlay。" :
                              L"如弹出驱动安装提示请点取消；手机点一次「信任」。";
#endif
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

#ifdef NEXT695
    if (!stopping23 && !secondSeen23 && (!snap || !session20()->directCfg6_688)) {
        ui683_btn(dc, 40, 390, 268, 456, C683_CARD2, C683_ACCENT, small, L"设置");
        ui683_btn(dc, 286, 390, 514, 456, C683_CARD2, C683_TEXT, small, L"打开原车蓝牙");
        ui683_btn(dc, 532, 390, 760, 456, C683_CARD2, C683_AMBER, small, L"返回原车（待命）");
    } else {
        ui683_btn(dc, 40, 390, 760, 456, C683_CARD2, C683_TEXT, big,
                  stopping23 ? L"正在结束，请等待…" : L"取消并返回主页");
    }
#elif defined(NEXT688)
    if (!stopping23 && !secondSeen23 && (!snap || !session20()->directCfg6_688)) {
        ui683_btn(dc, 40, 390, 388, 456, C683_CARD2, C683_ACCENT, big, L"设置");
        ui683_btn(dc, 412, 390, 760, 456, C683_CARD2, C683_TEXT, big, L"取消并返回主页");
    } else {
        ui683_btn(dc, 40, 390, 760, 456, C683_CARD2, C683_TEXT, big,
                  stopping23 ? L"正在结束，请等待…" : L"取消并返回主页");
    }
#else
    ui683_btn(dc, 40, 390, 760, 456, C683_CARD2, C683_TEXT, big,
              stopping23 ? L"正在结束，请等待…" : L"取消并返回主页");
#endif
}

static void ui683_paint_return(U dc, int is_saved) {
    fill(dc, 0, 0, 800, 480, C683_BG);
    fill(dc, 36, 22, 42, 54, C683_ACCENT);
    text(dc, 52, 16, 460, 60, C683_TEXT, big, is_saved ? L"报告已保存" : L"连接已结束");
    fill(dc, 36, 86, 764, 260, C683_CARD);
    fill(dc, 36, 86, 764, 91, clean ? C683_ACCENT : C683_AMBER);
    text(dc, 60, 118, 740, 174, clean ? C683_ACCENT : C683_AMBER, big,
         is_saved ? (dest + sizeof(USB) / 2 - 1) : L"可保存本次诊断报告到 SD 卡");
    text(dc, 60, 184, 740, 232, C683_TEXT, small, note ? note : verdict());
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
        ui681.painted = 1u;
        return;
    }
    if (ui681.page == PAGE684_ADVANCED) {
        ui684_paint_advanced(dc);
    } else if (ui681.page == PAGE683_SETTINGS) {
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
#ifdef NEXT695
    if (ui695Hidden) return;
#endif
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
        vid680.ring->cfg684.triple_tap_menu = ui681.tripleTapMenus;
        vid680.ring->cfg684.swipe_menu = ui681.swipeMenus;
        vid680.ring->cfg684.pair_saved = pairSaved684 ? 1u : 0u;
        vid680.ring->cfg684.pair_wrote = pairWrote684 ? 1u : 0u;
        vid680.ring->cfg684.pair_wiped = pairWiped684 ? 1u : 0u;
        cfgResult683 = vid680.ring->cfg683;
        cfgResult684 = vid680.ring->cfg684;
#ifdef NEXT687
        cfgResult687 = vid680.ring->cfg687;
#endif
#ifdef NEXT688
        vid680.ring->cfg688.beep_count = aud688BeepCount;
        vid680.ring->cfg688.beep_last_err = aud688BeepLastErr;
        vid680.ring->cfg688.cfg_loaded = cfg688Loaded;
        vid680.ring->cfg688.cfg_saved = cfg688Saved;
        if (snap && session20()->directCfg6_688) vid680.ring->cfg688.direct_cfg6 = 1u;
        cfgResult688 = vid680.ring->cfg688;
#endif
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
    if (vid680.ring) {
        vid680.ring->cfg683.menuOpens = ui681.menuOpens;
        vid680.ring->cfg684.triple_tap_menu = ui681.tripleTapMenus;
        vid680.ring->cfg684.swipe_menu = ui681.swipeMenus;
    }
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
#ifdef NEXT695
    if (ui695Hidden) {
        if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
            vid680_barrier();
            vid680.ring->rd_seq = vid680.ring->wr_seq;
        }
        return;
    }
#endif
    Touch681 *t = ui681_link();
    if (!t || ui681.closing) return;
    U before = GetTickCount();
    if (ui681.prevPoll) t681_max(&M681(t, UiGap), before - ui681.prevPoll);
    ui681.prevPoll = before;

    /* 1.0 s long-press in top-right corner (x>=680, y<=100). */
    if (ui681.owner == G683_CORNER_HOLD && !ui681.menuOpen && ui681.cornerTick &&
        (U)(before - ui681.cornerTick) >= 1000u) {
        ui683_open_menu(h);
        return;
    }
    /* NOTE: 6.84 removes the 6.83 300 ms G683_SWIPE_PEND auto-cancellation so slow
       resistive drags or decoding jitter never kill a top-edge swipe-down. */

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

#ifdef NEXT695
static int ui695_wstr_eq(const C *a, const C *b) {
    U i = 0u;
    if (!a || !b) return 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == 0 && b[i] == 0;
}

static void ui695_resolve_apis(void) {
    if (ui695ApisResolved) return;
    ui695ApisResolved = 1u;
    U lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) return;
    ui695GetFg = (U (*)(void))GetProcAddressW(lib, L"GetForegroundWindow");
    ui695SetFg = (U (*)(U))GetProcAddressW(lib, L"SetForegroundWindow");
    ui695GetCls = (int (*)(U, C *, int))GetProcAddressW(lib, L"GetClassNameW");
    ui695GetTxt = (int (*)(U, C *, int))GetProcAddressW(lib, L"GetWindowTextW");
    ui695FindWnd = (U (*)(const C *, const C *))GetProcAddressW(lib, L"FindWindowW");
}

static void ui695_hide_to_standby(U h, U open_oem_bt) {
    ui695_resolve_apis();
    ui681_cancel();
    ui681_cut();
    ui681.menuOpen = 0u;
    if (vid680_active()) ui681.page = PAGE683_CARPLAY;
    vid683_pause_overlay();
    ui695Hidden = 1u;
    ui681.focused = 0u;
    if (h) ShowWindow(h, 0);
    if (open_oem_bt) {
        U bt;
        ui695AllowOemBtOnce = 1u;
        ui695PrevFgWasBt = 0u;
        bt = ui695FindWnd ? ui695FindWnd(L"CISWnd", L"CIS Bluetooth") : 0u;
        if (!bt) bt = ui695LastBtHwnd;
        if (bt) {
            ShowWindow(bt, 5);
            if (ui695SetFg) ui695SetFg(bt);
        }
    } else if (ui695FindWnd && ui695SetFg) {
        U magr = ui695FindWnd(L"Roadrover Manager", L"MAGR");
        if (magr) ui695SetFg(magr);
    }
}

static void ui695_wake_to_foreground(U h) {
    ui695_resolve_apis();
    ui695Hidden = 0u;
    ui695UserHiddenSession = 0u;
    ui695AllowOemBtOnce = 0u;
    if (h) {
        ShowWindow(h, 5);
        if (ui695SetFg) ui695SetFg(h);
    }
    ui681.focused = 1u;
    if (playing && vid680.swMode && !ui681.menuOpen) {
        (void)vid683_resume_overlay(h);
        if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
            vid680.ring->cfg688.resume_kf_seq++;
        }
    }
    if (h) {
        InvalidateRect(h, 0, 0);
        UpdateWindow(h);
    }
    ui681_cut();
}

#ifdef NEXT696
#define BOOT696_HKLM     0x80000002u
#define BOOT696_DIR      L"\\iNAND"
#ifdef NEXT697
#define BOOT696_EXE_PATH L"\\iNAND\\CEBOOT697.EXE"
#define ceboot696 ceboot697
static U bootStage697, bootQuery697[2];
#else
#define BOOT696_EXE_PATH L"\\iNAND\\CEBOOT696.EXE"
#endif
#define BOOT696_INIT_KEY L"init"
#define BOOT696_LAUNCH   L"Launch110"
#define BOOT696_DEPEND   L"Depend110"
static const B boot696Depend[6] = { 0x14u, 0x00u, 0x1Eu, 0x00u, 0x32u, 0x00u };

static void ui696_resolve_boot_apis(void) {
    if (ui696BootApisResolved) return;
    ui696BootApisResolved = 1u;
    U lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) return;
    ui696RegOpen  = (int (*)(U, const C *, U, U, U *))GetProcAddressW(lib, L"RegOpenKeyExW");
    ui696RegQuery = (int (*)(U, const C *, U *, U *, void *, U *))GetProcAddressW(lib, L"RegQueryValueExW");
    ui696RegSet   = (int (*)(U, const C *, U, U, const void *, U))GetProcAddressW(lib, L"RegSetValueExW");
    ui696RegDel   = (int (*)(U, const C *))GetProcAddressW(lib, L"RegDeleteValueW");
    ui696RegFlush = (int (*)(U))GetProcAddressW(lib, L"RegFlushKey");
    ui696RegClose = (int (*)(U))GetProcAddressW(lib, L"RegCloseKey");
    ui696GetAttr  = (U (*)(const C *))GetProcAddressW(lib, L"GetFileAttributesW");
    ui696DelFile  = (int (*)(const C *))GetProcAddressW(lib, L"DeleteFileW");
}

static int ui696_file_matches(const C *path, const B *expect, U len) {
    B buf[512];
    U f = CreateFileW(path, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    U off = 0u, n = 0u;
    if (f == BAD) return 0;
    while (off < len) {
        U want = (len - off) > (U)sizeof(buf) ? (U)sizeof(buf) : (len - off);
        n = 0u;
        if (!ReadFile(f, buf, want, &n, 0) || n != want) { CloseHandle(f); return 0; }
        for (U i = 0u; i < want; i++) {
            if (buf[i] != expect[off + i]) { CloseHandle(f); return 0; }
        }
        off += want;
    }
    n = 0u;
    if (!ReadFile(f, buf, 1u, &n, 0) || n != 0u) { CloseHandle(f); return 0; }
    CloseHandle(f);
    return 1;
}

static int ui696_reg_launch_matches(U hk) {
    C cur[128];
    U typ = 0u, sz = (U)sizeof(cur);
    if (!ui696RegQuery) return 0;
    if (ui696RegQuery(hk, BOOT696_LAUNCH, 0, &typ, cur, &sz) != 0 || typ != 1u) return 0;
    return sz == (U)sizeof(BOOT696_EXE_PATH) && ui695_wstr_eq(cur, BOOT696_EXE_PATH);
}

static int ui696_reg_depend_matches(U hk) {
    B cur[16];
    U typ = 0u, sz = (U)sizeof(cur);
    if (!ui696RegQuery) return 0;
    if (ui696RegQuery(hk, BOOT696_DEPEND, 0, &typ, cur, &sz) != 0 || typ != 3u) return 0;
    if (sz != (U)sizeof(boot696Depend)) return 0;
    for (U i = 0u; i < (U)sizeof(boot696Depend); i++) {
        if (cur[i] != boot696Depend[i]) return 0;
    }
    return 1;
}

static void ui696_probe_preexisting_boot(void) {
    U hk = 0u;
    ui696_resolve_boot_apis();
    if (!ui696RegOpen || !ui696RegQuery || !ui696RegClose) return;
    if (ui696RegOpen(BOOT696_HKLM, BOOT696_INIT_KEY, 0u, 0u, &hk) == 0 && hk) {
        if (ui696_reg_launch_matches(hk)) ui696BootRegPreExisting = 1u;
        (void)ui696RegClose(hk);
    }
}

static void ui696_sync_boot_autostart(U enable) {
    U hk = 0u;
    int rc;
    ui696_resolve_boot_apis();
#ifdef NEXT697
    bootStage697 = bootQuery697[0] = bootQuery697[1] = 0;
#endif
    ui696BootLastErr = ui696BootFlushed = 0u;
    if (!ui696RegOpen || !ui696RegQuery || !ui696RegSet || !ui696RegDel || !ui696RegClose ||
        !ui696RegFlush || !ui696GetAttr || !ui696DelFile || !find(L"SignalStarted")) {
        ui696BootLastErr = 127u; return;
    }
    rc = ui696RegOpen(BOOT696_HKLM, BOOT696_INIT_KEY, 0, 0, &hk);
    if (rc || !hk) { ui696BootLastErr = rc ? (U)rc : 6u; return; }
    U typ, size = 0;
#ifdef NEXT697
    bootStage697 = 1;
    bootQuery697[0] = ui696RegQuery(hk,BOOT696_LAUNCH,0,&typ,0,&size);
    size=0;
    bootQuery697[1] = ui696RegQuery(hk,BOOT696_DEPEND,0,&typ,0,&size);
    int vacant = bootQuery697[0]==2 && bootQuery697[1]==2;
#else
    int vacant = ui696RegQuery(hk, BOOT696_LAUNCH, 0, &typ, 0, &size) == 2 &&
                 ui696RegQuery(hk, BOOT696_DEPEND, 0, &typ, 0, &size) == 2;
#endif
    int ours = ui696_reg_launch_matches(hk) && ui696_reg_depend_matches(hk);
    int match = ui696_file_matches(BOOT696_EXE_PATH, ceboot696, sizeof(ceboot696));
    rc = 183;
#ifdef NEXT697
    if (enable && vacant) {
        bootStage697 = 2;
        U attr = ui696GetAttr(BOOT696_DIR);
        if (attr == BAD) { rc=GetLastError(); if (!rc) rc=3; goto out; }
        if (!(attr & 16u)) {rc=267;goto out;}
        if (!match) {
            bootStage697 = 3;
            U f = CreateFileW(BOOT696_EXE_PATH,0x40000000u,0,0,1u,0x80u,0);
            if (f==BAD) {rc=GetLastError(); if (!rc) rc=5;goto out;}
            bootStage697 = 4;
#else
    if (enable && vacant && !match && ui696GetAttr(BOOT696_DIR) != BAD &&
        (ui696GetAttr(BOOT696_DIR) & 16u)) {
        U f = CreateFileW(BOOT696_EXE_PATH, 0x40000000u, 0, 0, 1u, 0x80u, 0);
        if (f == BAD) goto out;
#endif
        U n = 0, ok = WriteFile(f, ceboot696, sizeof(ceboot696), &n, 0);
        rc = 5;
        if (!CloseHandle(f) || !ok || n != sizeof(ceboot696) ||
            !ui696_file_matches(BOOT696_EXE_PATH, ceboot696, sizeof(ceboot696))) {
            ui696DelFile(BOOT696_EXE_PATH); goto out;
        }
#ifdef NEXT697
        }
        bootStage697 = 5;
#endif
        ui696BootFileInstalled = 1;
        rc = ui696RegSet(hk,BOOT696_DEPEND,0,3,boot696Depend,sizeof(boot696Depend));
        if (!rc) {
#ifdef NEXT697
            bootStage697 = 6;
#endif
            rc = ui696RegSet(hk,BOOT696_LAUNCH,0,1,BOOT696_EXE_PATH,sizeof(BOOT696_EXE_PATH));
            if (rc) ui696RegDel(hk,BOOT696_DEPEND);
        }
        if (rc) { if (!match) ui696BootFileInstalled = !ui696DelFile(BOOT696_EXE_PATH); goto out; }
        if (!ui696_reg_launch_matches(hk) || !ui696_reg_depend_matches(hk)) {rc=5;goto out;}
        ui696BootRegInstalled = 1;
    } else if (!enable && ours && match) {
        rc = ui696RegDel(hk,BOOT696_LAUNCH);
        if (!rc) rc = ui696RegDel(hk,BOOT696_DEPEND);
        if (rc) goto out;
        ui696BootRegInstalled = 0;
    } else if (!(enable && match && ours)) goto out;
#ifdef NEXT697
    bootStage697 = 7;
#endif
    rc = ui696RegFlush(BOOT696_HKLM);
    ui696BootFlushed = !rc;
    if (!rc && !enable) {
        ui696BootFileInstalled = !ui696DelFile(BOOT696_EXE_PATH);
        if (ui696BootFileInstalled) rc = 5;
    }
out:
    ui696RegClose(hk);
    ui696BootLastErr = (U)rc;
}
#endif

static void ui695_after_create(U h) {
    ui695_resolve_apis();
#ifdef NEXT696
    ui696_probe_preexisting_boot();
    ui696BootRegInstalled = ui696BootRegPreExisting;
    ui696BootFileInstalled = ui696_file_matches(BOOT696_EXE_PATH, ceboot696, sizeof(ceboot696));
#endif
    ui695SeenWakeSeq = gate ? gate->wakeSeq : 0u;
    ui695PrevPhone = 0u;
    ui695PrevVidActive = 0u;
    ui695PrevFgWasBt = 0u;
    ui695AllowOemBtOnce = 0u;
    ui695UserHiddenSession = 0u;
    ui695RearmPending = 0u;
    ui695RearmTries = 0u;
    (void)SetTimer(h, STANDBY_TIMER695, STANDBY_MS695, 0);
    if (settings683.standbyMode) {
        ui695Hidden = 1u;
        ui681.focused = 0u;
        if (!inventory(&empty) && !empty.mass) {
            reconnect_reset683(h);
        } else {
            ui695RearmPending = 1u;
            ui695RearmAt = GetTickCount() + 800u;
            ui695RearmTries = 0u;
        }
    } else {
        ui695Hidden = 0u;
        ShowWindow(h, 5);
        UpdateWindow(h);
        if (pairSaved684 && !playing && phase == REMOVE &&
            ui681.page == PAGE683_HOME && !hasReport683) {
            if (settings683.autoStartZero) {
                autoStart684 = 0u;
                ui683_handle_local(h, UI683_HOME_START);
                InvalidateRect(h, 0, 0);
            } else {
                startSince684 = GetTickCount();
                autoStart684 = SetTimer(h, AUTO_START_TIMER684, AUTO_START_MS684, 0) != 0;
            }
        }
    }
}

static void ui695_standby_tick(U h) {
    U now = GetTickCount();
    ui695_resolve_apis();

    if (ui695RearmPending && (int)(now - ui695RearmAt) >= 0) {
        if (playing || !settings683.standbyMode) {
            ui695RearmPending = 0u;
        } else if (!inventory(&empty) && !empty.mass) {
            reconnect_reset683(h);
            if (playing) ui695RearmPending = 0u;
            else if (++ui695RearmTries >= 5u) ui695RearmPending = 0u;
            else ui695RearmAt = now + 800u;
        } else if (++ui695RearmTries >= 5u) {
            ui695RearmPending = 0u;
        } else {
            ui695RearmAt = now + 800u;
        }
    }

    if (gate && gate->wakeSeq != ui695SeenWakeSeq) {
        ui695SeenWakeSeq = gate->wakeSeq;
        if (!playing && phase == REMOVE && ui681.page == PAGE683_HOME &&
            !inventory(&empty) && !empty.mass && settings683.standbyMode) {
            reconnect_reset683(h);
        }
        ui695_wake_to_foreground(h);
    }

    {
        U phoneNow = (playing && (firstSeen23 || secondSeen23 ||
                      (snap && snap->step && snap->step != 0xffffffffu) ||
                      vid680_active())) ? 1u : 0u;
        U vidNow = (playing && vid680_active()) ? 1u : 0u;
        if ((phoneNow && !ui695PrevPhone) || (vidNow && !ui695PrevVidActive && !ui695UserHiddenSession)) {
            if (phoneNow && !ui695PrevPhone) ui695UsbAutoWakes++;
            ui695_wake_to_foreground(h);
        }
        ui695PrevPhone = phoneNow;
        ui695PrevVidActive = vidNow;
    }

    if (settings683.standbyMode && ui695GetFg) {
        U fg = ui695GetFg();
        U isBt = 0u;
        if (fg && fg != h && ui695GetCls && ui695GetTxt) {
            C cls[32], ttl[32];
            cls[0] = 0; ttl[0] = 0;
            (void)ui695GetCls(fg, cls, 32);
            (void)ui695GetTxt(fg, ttl, 32);
            if (ui695_wstr_eq(cls, L"CISWnd") && ui695_wstr_eq(ttl, L"CIS Bluetooth")) {
                isBt = 1u;
            }
        }
        if (isBt && !ui695PrevFgWasBt) {
            ui695LastBtHwnd = fg;
            if (ui695AllowOemBtOnce) {
                ui695AllowOemBtOnce = 0u;
            } else {
                ui695BtAutoWakes++;
                if (!playing && phase == REMOVE && ui681.page == PAGE683_HOME &&
                    !inventory(&empty) && !empty.mass) {
                    reconnect_reset683(h);
                }
                ui695_wake_to_foreground(h);
            }
        }
        ui695PrevFgWasBt = isBt;
    }
}
#endif

static U ui683_hit_menu(int px, int py) {
#ifdef NEXT695
    if (px < 120 || px >= 680) return 0u;
    if (py >= 102 && py < 160) return QM683_RESUME;
    if (py >= 170 && py < 226) return (px < 390) ? QM683_NIGHT : (px >= 410) ? QM683_AUDIO : 0u;
    if (py >= 236 && py < 292) return (px < 390) ? QM695_HIDE_OEM : (px >= 410) ? QM695_OEM_BT : 0u;
    if (py >= 302 && py < 358) return (px < 390) ? QM683_DISCONNECT : (px >= 410) ? QM683_REPORT : 0u;
    if (py >= 368 && py < 424) return QM683_EXIT;
    return 0u;
#else
    if (px < 120 || px >= 680) return 0u;
    if (py >= 132 && py < 194) return QM683_RESUME;
    if (py >= 210 && py < 274) return (px < 390) ? QM683_NIGHT : (px >= 410) ? QM683_AUDIO : 0u;
    if (py >= 290 && py < 354) return (px < 390) ? QM683_DISCONNECT : (px >= 410) ? QM683_REPORT : 0u;
    if (py >= 370 && py < 418) return QM683_EXIT;
    return 0u;
#endif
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
#ifdef NEXT688
    if (py >= 76 && py < 152) {
        if (px >= 36 && px < 390) return UI683_SET_AUDIO;
        if (px >= 410 && px < 764) return UI683_SET_NIGHT;
    }
    if (py >= 164 && py < 240) {
        if (px >= 36 && px < 390) return UI687_SET_RES;
        if (px >= 410 && px < 764) return UI688_SET_AUDPROF;
    }
    if (py >= 252 && py < 328) {
        if (px >= 36 && px < 390) return UI688_SET_BEEP;
        if (px >= 410 && px < 764) return UI684_SET_PAIR;
    }
    if (py >= 340 && py < 416) {
        if (px >= 36 && px < 390 && hasReport683) return UI683_SET_REPORT;
        if (px >= 410 && px < 764) return UI684_SET_ADV;
    }
#elif defined(NEXT687)
    if (py >= 82 && py < 174) {
        if (px >= 36 && px < 390) return UI683_SET_AUDIO;
        if (px >= 410 && px < 764) return UI683_SET_NIGHT;
    }
    if (py >= 188 && py < 280) {
        if (px >= 36 && px < 390) return UI687_SET_RES;
        if (px >= 410 && px < 764) return UI684_SET_PAIR;
    }
    if (py >= 294 && py < 386) {
        if (px >= 36 && px < 390 && hasReport683) return UI683_SET_REPORT;
        if (px >= 410 && px < 764) return UI684_SET_ADV;
    }
#else
    if (py >= 88 && py < 196) {
        if (px >= 36 && px < 390) return UI683_SET_AUDIO;
        if (px >= 410 && px < 764) return UI683_SET_NIGHT;
    }
    if (py >= 214 && py < 322) {
        if (px >= 36 && px < 390) return UI684_SET_PAIR;
        if (px >= 410 && px < 764 && hasReport683) return UI683_SET_REPORT;
    }
    if (px >= 36 && px < 764 && py >= 340 && py < 424) return UI684_SET_ADV;
#endif
    return 0u;
}

static U ui684_hit_advanced(int px, int py) {
    if (px >= 600 && px < 764 && py >= 18 && py < 62) return UI684_ADV_BACK;
#ifdef NEXT695
    if (py >= 82 && py < 174) {
        if (px >= 36 && px < 390) return UI683_SET_MODE;
        if (px >= 410 && px < 764) return UI684_ADV_FASTDEC;
    }
    if (py >= 188 && py < 280) {
        if (px >= 36 && px < 390) return UI683_SET_DECODE;
        if (px >= 410 && px < 764) return UI683_SET_USBSZ;
    }
    if (py >= 294 && py < 386) {
        if (px >= 36 && px < 390) return UI693_ADV_AUTOSTART;
        if (px >= 410 && px < 764) return UI695_ADV_STANDBY;
    }
#elif defined(NEXT693)
    if (py >= 82 && py < 174) {
        if (px >= 36 && px < 390) return UI683_SET_MODE;
        if (px >= 410 && px < 764) return UI684_ADV_FASTDEC;
    }
    if (py >= 188 && py < 280) {
        if (px >= 36 && px < 390) return UI683_SET_DECODE;
        if (px >= 410 && px < 764) return UI683_SET_USBSZ;
    }
    if (py >= 294 && py < 386 && px >= 36 && px < 764) return UI693_ADV_AUTOSTART;
#else
    if (py >= 98 && py < 218) {
        if (px >= 36 && px < 390) return UI683_SET_MODE;
        if (px >= 410 && px < 764) return UI684_ADV_FASTDEC;
    }
    if (py >= 240 && py < 360) {
        if (px >= 36 && px < 390) return UI683_SET_DECODE;
        if (px >= 410 && px < 764) return UI683_SET_USBSZ;
    }
#endif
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
    if (ui681.page == PAGE684_ADVANCED) return ui684_hit_advanced(px, py);
    if (ui681.page == PAGE683_SETTINGS) return ui683_hit_settings(px, py);
    if (phase == REMOVE || ui681.page == PAGE683_HOME) return ui683_hit_home(px, py);
    if (phase == RETURN_DISK) return ui683_hit_return(px, py, 0);
    if (phase == SAVED) return ui683_hit_return(px, py, 1);
#ifdef NEXT695
    if (playing && py >= 390 && py < 456) {
        if (!stopping23 && !secondSeen23 && (!snap || !session20()->directCfg6_688)) {
            if (px >= 40 && px < 268) return UI688_CONN_SETTINGS;
            if (px >= 286 && px < 514) return UI695_CONN_OEM_BT;
            if (px >= 532 && px < 760) return UI695_CONN_HIDE;
        } else if (px >= 40 && px < 760) {
            return UI683_CONN_CANCEL;
        }
    }
#elif defined(NEXT688)
    if (playing && py >= 390 && py < 456) {
        if (!stopping23 && !secondSeen23 && (!snap || !session20()->directCfg6_688)) {
            if (px >= 40 && px < 388) return UI688_CONN_SETTINGS;
            if (px >= 412 && px < 760) return UI683_CONN_CANCEL;
        } else if (px >= 40 && px < 760) {
            return UI683_CONN_CANCEL;
        }
    }
#else
    if (playing && px >= 40 && px < 760 && py >= 390 && py < 456) return UI683_CONN_CANCEL;
#endif
    return 0u;
}

static void ui684_cancel_auto_home(U h) {
    if (autoHome684) KillTimer(h, AUTO_HOME_TIMER684);
    autoHome684 = 0u;
}

/* A failed write/readback must stay on the retry page, never show "saved". */
static void ui684_export(U h, U autoReturn) {
    ui684_cancel_auto_home(h);
    phase = RETURN_DISK;
    ui681.page = PAGE683_RETURN;
    save_report683(h);
    if (phase == SAVED) {
        ui681.page = PAGE683_SAVED;
        if (autoReturn && (clean
#ifdef NEXT685
            || deferredCleanup685
#endif
        )) {
            autoSince684 = GetTickCount();
            autoHome684 = SetTimer(h, AUTO_HOME_TIMER684, AUTO_HOME_MS684, 0) != 0;
            if (autoHome684) note = L"连接已结束，3 秒后返回主页。";
        }
        if (!clean) note = L"请断开手机，重新进入导航清理。";
    }
    ui681_cut();
    ui681_redraw();
}

static void ui683_handle_local(U h, U cmd) {
    if (cmd == QM683_RESUME) { ui683_close_menu(h); return; }
    if (cmd == QM683_NIGHT) {
        settings683.nightMode = settings683.nightMode ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui683_sync_cfg(1);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_AUDIO) {
        settings683.audioEnabled = settings683.audioEnabled ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui683_sync_cfg(0);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_DISCONNECT) {
        returnHomeAfterStop683 = 1u;
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 4);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_REPORT) {
        menuSave684 = 1u;
        returnHomeAfterStop683 = 0u;
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 5);
        ui681_redraw();
        return;
    }
    if (cmd == QM683_EXIT) {
        returnHomeAfterStop683 = 2u;
        ui681_stopping();
        ui681.menuOpen = 0u;
        ui681.page = PAGE683_CONNECTING;
        tick20(h, 6);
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
    if (cmd == UI683_HOME_SETTINGS || cmd == UI684_ADV_BACK) {
        note = 0;
        ui681.page = PAGE683_SETTINGS;
        ui681_redraw();
        return;
    }
    if (cmd == UI684_SET_ADV) {
        ui681.page = PAGE684_ADVANCED;
        ui681_redraw();
        return;
    }
    if (cmd == UI684_SET_PAIR) {
        if (pairSaved684) {
            note = pair684_forget() ? L"已清除配对记录；下次连接需在手机重新点「信任」" :
                                      L"未能确认删除，请检查测试 SD 卡后重试。";
        } else {
            note = L"当前没有已保存的配对记录";
        }
        ui681_redraw();
        return;
    }
    if (cmd == UI683_HOME_REPORT || cmd == UI683_SET_REPORT) {
        if (hasReport683) ui684_export(h, 0u);
        return;
    }
    if (cmd == UI683_HOME_EXIT || cmd == UI683_RET_EXIT) {
        DestroyWindow(h);
        return;
    }
    if (cmd == UI683_SET_BACK || cmd == UI683_RET_HOME) {
        ui684_cancel_auto_home(h);
        ui681.owner = G681_NONE;
        ui681_cut();
        release_session_map683();
        phase = REMOVE;
        ui681.page = PAGE683_HOME;
        note = 0;
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_MODE) {
        settings683.permanentMode = settings683.permanentMode ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
    }
    if (cmd == UI684_ADV_FASTDEC) {
        settings683.skipDeblock = settings683.skipDeblock ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_AUDIO) {
        settings683.audioEnabled = settings683.audioEnabled ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
    }
#ifdef NEXT687
    if (cmd == UI687_SET_RES) {
#ifdef NEXT693
        settings683.videoResMode = (settings683.videoResMode + 1u) % 4u;
#else
        settings683.videoResMode = (settings683.videoResMode + 1u) % 3u;
#endif
#ifdef NEXT688
        note = cfg688_save(&settings683) ? L"已切换并保存分辨率，下次连接生效" : L"已切换分辨率，下次连接 CarPlay 时生效";
#else
        note = L"已切换分辨率，下次连接 CarPlay 时生效";
#endif
        ui681_redraw();
        return;
    }
#endif
#ifdef NEXT693
    if (cmd == UI693_ADV_AUTOSTART) {
        settings683.autoStartZero = settings683.autoStartZero ? 0u : 1u;
        (void)cfg688_save(&settings683);
        ui681_redraw();
        return;
    }
#endif
#ifdef NEXT688
    if (cmd == UI688_SET_AUDPROF) {
        settings683.audioProfile = settings683.audioProfile ? 0u : 1u;
        note = cfg688_save(&settings683) ? L"已切换并保存音频方案，下次连接生效" : L"已切换音频方案，下次连接 CarPlay 时生效";
        ui681_redraw();
        return;
    }
    if (cmd == UI688_SET_BEEP) {
        U brate = aud688_test_beep();
        if (brate == 48000u) note = L"喇叭测试成功（48 kHz），如听到提示音说明车机音频正常";
        else if (brate == 44100u) note = L"喇叭测试成功（44.1 kHz），如听到提示音说明车机音频正常";
        else {
            U n0 = len;
            field(L"打开车机音频失败：err=", aud688BeepLastErr);
            report[len] = 0;
            note = report + n0;
            len = n0;
        }
        ui681_redraw();
        return;
    }
    if (cmd == UI688_CONN_SETTINGS) {
        returnHomeAfterStop683 = 3u;
        if (phase == PREPARE46) {
            finish12(h, L"stop");
            return;
        }
        tick20(h, 4);
        ui681_redraw();
        return;
    }
#endif
    if (cmd == UI683_SET_USBSZ) {
#ifdef NEXT692
        settings683.usbReadSize = (settings683.usbReadSize == 16384u) ? 8192u : 16384u;
#else
        settings683.usbReadSize = (settings683.usbReadSize == 16384u) ? 8192u :
                                  (settings683.usbReadSize == 8192u)  ? 32768u : 16384u;
#endif
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
    }
    if (cmd == UI683_SET_NIGHT) {
        settings683.nightMode = settings683.nightMode ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
    }
#ifdef NEXT695
    if (cmd == QM695_HIDE_OEM) {
        ui695UserHiddenSession = 1u;
        ui695_hide_to_standby(h, 0u);
        return;
    }
    if (cmd == QM695_OEM_BT) {
        ui695UserHiddenSession = 1u;
        ui695_hide_to_standby(h, 1u);
        return;
    }
    if (cmd == UI695_CONN_OEM_BT) {
        ui695_hide_to_standby(h, 1u);
        return;
    }
    if (cmd == UI695_CONN_HIDE) {
        ui695_hide_to_standby(h, 0u);
        return;
    }
    if (cmd == UI695_ADV_STANDBY) {
        settings683.standbyMode = settings683.standbyMode ? 0u : 1u;
        (void)cfg688_save(&settings683);
        ui681_redraw();
        return;
    }
#endif
    if (cmd == UI683_SET_DECODE) {
#ifdef NEXT696
        if (!settings683.standbyMode && !ui696BootRegInstalled) note = L"请先开启后台待命";
        else if (MessageBoxW(h, ui696BootRegInstalled ? L"移除本程序的点火启动项和引导文件？" :
                 L"写入 iNAND 和系统启动项？请保持供电，重启后验证。", CAP, 0x104u) == 6u) {
            ui696_sync_boot_autostart(!ui696BootRegInstalled);
#ifdef NEXT697
            if (ui696BootLastErr) {
                static const C *const stages[] = { L"系统接口",L"启动项占用或查询失败",L"iNAND 目录",L"创建引导文件",L"写入或校验",L"写依赖项",L"写启动项或回读",L"保存或清理" };
                U pos=len;
                add(stages[bootStage697]); field(L"，错误码 ",ui696BootLastErr); report[len]=0;
                MessageBoxW(h,report+pos,CAP,0); len=pos;
            }
#endif
            note = ui696BootLastErr ? L"操作未完成，请检查启动项冲突或写入权限" :
                   ui696BootRegInstalled ? L"已登记，请重启验证点火自启" : L"点火自启已移除";
        }
        ui681_redraw(); return;
#elif defined(NEXT695)
        settings683.asyncDecode = 0u;
        note = L"单核车机已锁定主线程兼容模式，防止后台线程饥饿";
        (void)cfg688_save(&settings683);
        ui681_redraw();
        return;
#else
        settings683.asyncDecode = settings683.asyncDecode ? 0u : 1u;
#ifdef NEXT688
        (void)cfg688_save(&settings683);
#endif
        ui681_redraw();
        return;
#endif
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
        ui684_export(h, 0u);
        return;
    }
}

static void ui684_fwd_tap(Touch681 *t, U sx, U sy, U lx, U ly) {
    if (!ui681_can_send(t)) return;
    M681(t, Down)++;
    if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
    if (t681_put(t, vid681Scene, T681_DOWN, sx, sy)) {
        M681(t, Up)++;
#ifdef NEXT696
        if (ui696_iabs((int)lx - (int)sx) <= 36 && ui696_iabs((int)ly - (int)sy) <= 36) {
            lx = sx;
            ly = sy;
            ui696TapSnaps++;
        }
#endif
        t681_put(t, vid681Scene, T681_UP, lx, ly);
    }
}

static int ui681_input(U h, U msg, U w, U l) {
    if (h) ui681.h = h;
    /* One launch only: do not restart over a report, a manual disconnect,
       or a visit to Settings. The normal Start command still checks USB. */
#ifdef NEXT688
    if (msg == 1u) {
        (void)cfg688_load(&settings683);
#ifdef NEXT696
        if (cfg696MigratedBt) {
            (void)cfg688_save(&settings683);
            cfg696MigratedBt = 0u;
        }
#endif
    }
#endif
#ifdef NEXT695
    if (msg == 0x113u && w == STANDBY_TIMER695) {
        ui695_standby_tick(h);
        return 1;
    }
#else
    if (msg == 1u && pairSaved684 && !playing && phase == REMOVE &&
        ui681.page == PAGE683_HOME && !hasReport683) {
#ifdef NEXT693
        if (settings683.autoStartZero) {
            autoStart684 = 0u;
            ui683_handle_local(h, UI683_HOME_START);
            InvalidateRect(h, 0, 0);
        } else {
            startSince684 = GetTickCount();
            autoStart684 = SetTimer(h, AUTO_START_TIMER684, AUTO_START_MS684, 0) != 0;
        }
#else
        startSince684 = GetTickCount();
        autoStart684 = SetTimer(h, AUTO_START_TIMER684, AUTO_START_MS684, 0) != 0;
#endif
    }
#endif
    if (msg == 0x113u && w == AUTO_START_TIMER684) {
        if (autoStart684 && (U)(GetTickCount() - startSince684) >= AUTO_START_MS684) {
            KillTimer(h, AUTO_START_TIMER684);
            autoStart684 = 0u;
            if (!playing && phase == REMOVE && ui681.page == PAGE683_HOME &&
                !ui681.owner && !hasReport683 && pairSaved684 && pair684_exists())
                ui683_handle_local(h, UI683_HOME_START);
            InvalidateRect(h, 0, 0);
        }
        return 1;
    }
    if (autoStart684 && (msg == 0x201u || msg == 0x100u || msg == 8u ||
        msg == 16u || msg == 2u || (msg == 6u && !(w & 0xffffu)) || (msg == 24u && !w))) {
        KillTimer(h, AUTO_START_TIMER684);
        autoStart684 = 0u;
        if (msg != 2u) InvalidateRect(h, 0, 0);
    }
    /* PREPARE46 has no mapped Session20 for the legacy tick20 cancel path. */
    if (playing && phase == PREPARE46 && (msg == 16u || (msg == 0x100u && w == 27u))) {
        ui683_handle_local(h, UI683_CONN_CANCEL);
        return 1;
    }
    if (msg == 0x113u && w == AUTO_HOME_TIMER684) {
        if (autoHome684 && (U)(GetTickCount() - autoSince684) >= AUTO_HOME_MS684) {
            ui684_cancel_auto_home(h);
            if (!playing && phase == SAVED && ui681.page == PAGE683_SAVED)
                ui683_handle_local(h, UI683_RET_HOME);
        }
        return 1;
    }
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
#ifdef NEXT694
    int px = (short)(l & 65535u), py = (short)(l >> 16);
    U lx = ui683_clamp(px, 799u), ly = ui683_clamp(py, 479u);

    /* 6.94: never let cutTick swallow local UI buttons (Home/Settings/Quick Menu/Exit/Save). */
    if (!ui681.active || ui681.menuOpen || !playing || phase != WAIT_PHONE) {
        if (msg == 0x201u) {
            ui681.owner = ui683_hit_local(px, py);
            if (!ui681.owner) ui681.owner = G681_IGNORE;
#ifdef NEXT696
            ui696LocalDownX = lx;
            ui696LocalDownY = ly;
#endif
        } else if (msg == 0x202u) {
            U hit_id = ui683_hit_local(px, py);
            U down_id = ui681.owner;
            ui681.owner = G681_NONE;
#ifdef NEXT696
            if (down_id >= 10u &&
                (hit_id == down_id ||
                 (hit_id == 0u &&
                  ui696_iabs((int)lx - (int)ui696LocalDownX) <= 36 &&
                  ui696_iabs((int)ly - (int)ui696LocalDownY) <= 36))) {
                ui683_handle_local(h, down_id);
            }
#else
            if (down_id >= 10u && hit_id == down_id) {
                ui683_handle_local(h, down_id);
            }
#endif
        }
        return 1;
    }

    /* 6.94: exempt top-right corner and top-edge swipe menu gestures from stale cutTick drop. */
    if (ui681.msgValid && ui681.cutValid && (int)(ui681.msgTick - ui681.cutTick) < 0) {
        U in_menu_zone = (px >= 680 && py >= 0 && py <= 100) || (py >= 0 && py <= 72);
        if (!in_menu_zone && ui681.owner != G683_CORNER_HOLD && ui681.owner != G683_SWIPE_PEND) {
            if (t) M681(t, Stale)++;
            return 1;
        }
    }
#else
    if (ui681.msgValid && ui681.cutValid && (int)(ui681.msgTick - ui681.cutTick) < 0) {
        if (t) M681(t, Stale)++;
        return 1;
    }
    int px = (short)(l & 65535u), py = (short)(l >> 16);
    U lx = ui683_clamp(px, 799u), ly = ui683_clamp(py, 479u);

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
#endif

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
        if (px >= 680 && py >= 0 && py <= 100) {
            /* Top-right corner: supports triple-tap (in 2 s), 1.0 s hold, AND swipe down. */
            ui681.owner = G683_CORNER_HOLD;
            ui681.swipeStartX = lx;
            ui681.swipeStartY = ly;
            ui681.cornerX = lx;
            ui681.cornerY = ly;
            ui681.cornerTick = GetTickCount();
            if (!ui681.cornerTick) ui681.cornerTick = 1u;
        } else if (py >= 0 && py <= 72) {
            /* Wide top swipe zone (0..72 px) with zero 300 ms cancellation. */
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
#ifdef NEXT696
            ui696DownX = lx;
            ui696DownY = ly;
            ui696DownTick = GetTickCount();
            ui696Dragging = 0u;
            ui696SmoothX = lx;
            ui696SmoothY = ly;
#endif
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
        if (sdy >= 60 && (int)ui681.cornerY <= 72 && dx <= 120) {
            ui681.swipeMenus++;
            ui681.cornerTapCount = 0u;
            ui683_open_menu(h);
            return 1;
        }
        if (msg == 0x200u) {
            if ((int)ui681.cornerY <= 72 && sdy > 24 && dx <= 120) {
                ui681.cornerTick = 0u;
                ui681.owner = G683_SWIPE_PEND;
                return 1;
            }
            if (dx > 48 || dy > 48) {
                ui681.cornerTick = 0u;
                if (ui681_can_send(t) && t681_put(t, vid681Scene, T681_DOWN, ui681.cornerX, ui681.cornerY)) {
                    M681(t, Down)++;
                    if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
                    ui681.owner = G681_PHONE;
                    ui681.epoch = vid681Scene;
                    ui681.cfg = vid681Config;
                    ui681.x = lx;
                    ui681.y = ly;
#ifdef NEXT696
                    ui696DownX = ui681.cornerX;
                    ui696DownY = ui681.cornerY;
                    ui696Dragging = 1u;
                    ui696SmoothX = lx;
                    ui696SmoothY = ly;
#endif
                    M681(t, Move)++;
                    t681_put(t, ui681.epoch, T681_MOVE, lx, ly);
                } else {
                    ui681.owner = G681_IGNORE;
                }
            }
            return 1;
        }
        U sx = ui681.cornerX, sy = ui681.cornerY;
        U now = GetTickCount();
        ui681_uncapture();
#ifdef NEXT694
        if (ui681.cornerTapCount == 0u || (U)(now - ui681.cornerTapStart) > 3000u) {
#else
        if (ui681.cornerTapCount == 0u || (U)(now - ui681.cornerTapStart) > 2000u) {
#endif
            ui681.cornerTapStart = now;
            ui681.cornerTapCount = 1u;
        } else {
            ui681.cornerTapCount++;
        }
        if (ui681.cornerTapCount >= 3u) {
            ui681.cornerTapCount = 0u;
            ui681.tripleTapMenus++;
            ui683_open_menu(h);
            return 1;
        }
        ui684_fwd_tap(t, sx, sy, lx, ly);
        return 1;
    }

    if (ui681.owner == G683_SWIPE_PEND) {
        int sdx = (int)lx - (int)ui681.swipeStartX;
        int sdy = (int)ly - (int)ui681.swipeStartY;
        int dx = sdx < 0 ? -sdx : sdx;
        if (sdy >= 60 && dx <= 120) {
            ui681.swipeMenus++;
            ui683_open_menu(h);
            return 1;
        }
        if (msg == 0x200u) {
            if (dx > 120 || sdy < -24) {
                if (ui681_can_send(t) && t681_put(t, vid681Scene, T681_DOWN, ui681.swipeStartX, ui681.swipeStartY)) {
                    M681(t, Down)++;
                    if (!M681(t, InputAt)) M681(t, InputAt) = t681_ms(t);
                    ui681.owner = G681_PHONE;
                    ui681.epoch = vid681Scene;
                    ui681.cfg = vid681Config;
                    ui681.x = lx;
                    ui681.y = ly;
#ifdef NEXT696
                    ui696DownX = ui681.swipeStartX;
                    ui696DownY = ui681.swipeStartY;
                    ui696Dragging = 1u;
                    ui696SmoothX = lx;
                    ui696SmoothY = ly;
#endif
                    M681(t, Move)++;
                    t681_put(t, ui681.epoch, T681_MOVE, lx, ly);
                } else {
                    ui681.owner = G681_IGNORE;
                }
            }
            return 1;
        }
        U sx = ui681.swipeStartX, sy = ui681.swipeStartY;
        ui681_uncapture();
        ui684_fwd_tap(t, sx, sy, lx, ly);
        return 1;
    }

    if (ui681.owner == G681_PHONE) {
        if (!ui681_can_send(t) || ui681.epoch != vid681Scene || ui681.cfg != vid681Config) {
            ui681_cancel();
            return 1;
        }
#ifdef NEXT696
        if (msg == 0x200u) {
            int adx = ui696_iabs((int)lx - (int)ui696DownX);
            int ady = ui696_iabs((int)ly - (int)ui696DownY);
            if (!ui696Dragging) {
#ifdef NEXT697
                if (adx <= 8 && ady <= 8) {
#else
                if (adx <= 22 && ady <= 22) {
#endif
                    ui696MoveSuppressed++;
                    return 1;
                }
                ui696Dragging = 1u;
#ifdef NEXT697
                ui696SmoothX = lx; ui696SmoothY = ly;
#else
                ui696SmoothX = (ui696DownX + lx + 1u) >> 1;
                ui696SmoothY = (ui696DownY + ly + 1u) >> 1;
#endif
            } else {
#ifdef NEXT697
                ui696SmoothX = (ui696SmoothX + 3*lx + 2) >> 2;
                ui696SmoothY = (ui696SmoothY + 3*ly + 2) >> 2;
#else
                ui696SmoothX = (ui696SmoothX + lx + 1u) >> 1;
                ui696SmoothY = (ui696SmoothY + ly + 1u) >> 1;
#endif
            }
            if (ui696SmoothX != ui681.x || ui696SmoothY != ui681.y) {
                M681(t, Move)++;
                ui681.x = ui696SmoothX;
                ui681.y = ui696SmoothY;
                t681_put(t, ui681.epoch, T681_MOVE, ui696SmoothX, ui696SmoothY);
            }
            return 1;
        }
        M681(t, Up)++;
        {
            U ux = lx, uy = ly;
            if (!ui696Dragging) {
                if (ui696_iabs((int)lx - (int)ui696DownX) <= 36 &&
                    ui696_iabs((int)ly - (int)ui696DownY) <= 36) {
                    ux = ui696DownX;
                    uy = ui696DownY;
                    ui696TapSnaps++;
                }
            } else if (ui696_iabs((int)lx - (int)ui681.x) > 28 ||
                       ui696_iabs((int)ly - (int)ui681.y) > 28) {
                ux = ui681.x;
                uy = ui681.y;
                ui696LiftClamps++;
            } else {
                ux = (ui681.x + lx + 1u) >> 1;
                uy = (ui681.y + ly + 1u) >> 1;
            }
            t681_put(t, ui681.epoch, T681_UP, ux, uy);
        }
        ui681_uncapture();
        return 1;
#else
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
#endif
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
    field(L"lwA684Cfg=", cfgResult684.skip_deblock);
    field(L",", cfgResult684.worker_prio_ok);
    field(L",", cfgResult684.aud_prio_ok);
    field(L",", cfgResult684.pair_saved);
    field(L",", cfgResult684.pair_wrote);
    field(L",", cfgResult684.pair_wiped);
    field(L",", cfgResult684.triple_tap_menu);
    field(L",", cfgResult684.swipe_menu);
    field(L",", cfgResult684.unplug_exits);
    add(L"\r\n");
#ifdef NEXT687
    field(L"lwA687Cfg=", cfgResult687.video_res_mode);
    field(L",", cfgResult687.tcp_bp_enabled);
    add(L"\r\n");
#endif
#ifdef NEXT688
    field(L"lwA688Cfg=", cfgResult688.audio_profile);
    field(L",", cfgResult688.wave_out_rate);
    field(L",", cfgResult688.beep_count);
    field(L",", cfgResult688.beep_last_err);
    field(L",", cfgResult688.cfg_loaded);
    field(L",", cfgResult688.cfg_saved);
    field(L",", cfgResult688.direct_cfg6);
    add(L"\r\n");
#endif
#ifdef NEXT696
#ifdef NEXT697
    field(L"lwDiag697=",bootStage697); field(L",",bootQuery697[0]); field(L",",bootQuery697[1]);
    for (U k=0;k<5;k++) field(L",",vid680.cost697[k]);
    add(L"\r\n");
#endif
    field(L"lwA696Boot=", ui696BootRegPreExisting);
    field(L",", ui696BootFileInstalled);
    field(L",", ui696BootRegInstalled);
    field(L",", ui696BootFlushed);
    field(L",", ui696BootLastErr);
    add(L"\r\n");
    field(L"lwI696Pad=", ui696TapSnaps);
    field(L",", ui696MoveSuppressed);
    field(L",", ui696LiftClamps);
    add(L"\r\n");
#endif
}

#endif
