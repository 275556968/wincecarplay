// CEProbe 3.7: 800x480 RoadRover I9 hardware H.264 (MVED1) decode + overlay benchmark.
// Read-only with respect to car storage/registry; writes only \USB Disk\CEProbe\H2xx.TXT.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef int I;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C) == 2 && sizeof(void *) == 4, "requires 32-bit target and UTF-16");

#include "usb.h"

#define CAP L"CEProbe 3.7  |  H264 HW"
#define OUT_BUF_CAP 4096u
#define MAX_STREAM_BYTES 524288u
#define PASS1_TARGET_FRAMES 250u
#define PASS1_MAX_MS 10000u
#define PASS2_TARGET_FRAMES 100u
#define PASS2_MAX_MS 5000u
#define PASS2_PACE_MS 33u
#define FALLBACK_TARGET_FRAMES 50u
#define FALLBACK_MAX_MS 5000u

typedef struct { U size, major, minor, build, platform; C csd[128]; } Version;
typedef struct {
    W arch, reserved;
    U page, low, high, mask, cores, type, granularity;
    W level, revision;
} Sys;
typedef struct { U size, load, ram, freeRam, page, freePage, virt, freeVirt; } Mem;
typedef struct { I x, y, r, b; } Rect;
typedef I (*Proc)(U, U, U, U);
typedef struct {
    U style;
    Proc proc;
    I cls, win;
    U module, icon, cursor, bg;
    const C *menu, *name;
} Class;
typedef struct {
    I height, width, rotation, orientation, weight;
    B options[8];
    C face[32];
} Font;
typedef struct {
    U field0;
    U width;
    U height;
    const B *inBuf;
    U inLen;
    void *outSurf;
} H264DecParam;

_Static_assert(sizeof(Version) == 276 && sizeof(Sys) == 36 && sizeof(Mem) == 32, "CE ABI");
_Static_assert(sizeof(Class) == 40 && sizeof(Font) == 92 && sizeof(Rect) == 16, "Win32 ABI");
_Static_assert(sizeof(H264DecParam) == 24, "H264DecParam ABI");

extern U BeginPaint(U, void *);
extern U CloseHandle(U);
extern U CreateFileW(const C *, U, U, void *, U, U, void *);
extern U CreateFontIndirectW(Font *);
extern U CreateSolidBrush(U);
extern U CreateWindowExW(U, const C *, const C *, U, I, I, I, I, U, U, U, void *);
extern I DefWindowProcW(U, U, U, U);
extern U DeleteObject(U);
extern U DestroyWindow(U);
extern I DispatchMessageW(void *);
extern I DrawTextW(U, const C *, I, Rect *, U);
extern U EndPaint(U, void *);
extern I FillRect(U, Rect *, U);
extern U FreeLibrary(U);
extern U GetFileSize(U, U *);
extern U GetLastError(void);
extern I GetMessageW(void *, U, U, U);
extern U GetModuleFileNameW(void *, C *, U);
extern U GetModuleHandleW(const C *);
extern void *GetProcAddressW(U, const C *);
extern void GetSystemInfo(Sys *);
extern I GetSystemMetrics(I);
extern U GetTickCount(void);
extern U GetVersionExW(Version *);
extern void GlobalMemoryStatus(Mem *);
extern U InvalidateRect(U, Rect *, U);
extern U KillTimer(U, U);
extern U LoadLibraryW(const C *);
extern I MessageBoxW(void *, const C *, const C *, U);
extern I PeekMessageW(void *, U, U, U, U);
extern void PostQuitMessage(I);
extern U ReadFile(U, void *, U, U *, void *);
extern U RegisterClassW(Class *);
extern U SelectObject(U, U);
extern U SetBkMode(U, U);
extern U SetTextColor(U, U);
extern U SetTimer(U, U, U, void *);
extern U ShowWindow(U, U);
extern void Sleep(U);
extern U UpdateWindow(U);
extern U WriteFile(U, const void *, U, U *, void *);

typedef U (*PFN_FlushFileBuffers)(U);
typedef U (*PFN_GetIdleTime)(void);

typedef I (*PFN_CVR_CreateVideoRender)(void **outVR, U hwnd);
typedef void (*PFN_CVR_DeleteVideoRender)(void *vr);
typedef I (*PFN_CVR_SetVideoFormat)(void *vr, U fmt, U w, U h, const Rect *src, U *ioY, U *ioUV);
typedef I (*PFN_CVR_SetDisplayMode)(void *vr, U a1, U a2, U mode);
typedef I (*PFN_CVR_SetDstRect)(void *vr, U lF, U tF, U rF, U bF);
typedef I (*PFN_CVR_SetRenderLayer)(void *vr, U layer, U alphaLo, U alphaHi);
typedef I (*PFN_CVR_WaitComplete)(void *vr);
typedef I (*PFN_CVR_CreateSurface)(void *vr, void **outSurf, U count);
typedef I (*PFN_CVR_DestroySurface)(void *vr, void *surf);
typedef I (*PFN_CVR_LockSurface)(void *vr, void *surf);
typedef I (*PFN_CVR_UnlockSurface)(void *vr, void *surf);
typedef I (*PFN_CVR_Render)(void *vr, void *surf, U flags);

typedef I (*PFN_BSM_Init)(void *vr);
typedef void (*PFN_BSM_DeInit)(void);
typedef I (*PFN_BSM_OutputSurf)(void *surfDesc, U flags);

typedef void *(*PFN_h264_dec_open)(U arg0, U arg1, U useSurfMgr);
typedef I (*PFN_h264_dec_header)(void *ctx, H264DecParam *p);
typedef I (*PFN_h264_dec_process)(void *ctx, H264DecParam *p);
typedef I (*PFN_h264_dec_surface_lock)(void *ctx, U arg1, U lockFlags, U outPlanes[3]);
typedef I (*PFN_h264_dec_surface_unlock)(void *ctx);
typedef void (*PFN_h264_dec_close)(void *ctx);

static PFN_FlushFileBuffers pFlushFileBuffers;
static PFN_GetIdleTime pGetIdleTime;

static PFN_CVR_CreateVideoRender pCVR_CreateVideoRender;
static PFN_CVR_DeleteVideoRender pCVR_DeleteVideoRender;
static PFN_CVR_SetVideoFormat pCVR_SetVideoFormat;
static PFN_CVR_SetDisplayMode pCVR_SetDisplayMode;
static PFN_CVR_SetDstRect pCVR_SetDstRect;
static PFN_CVR_SetRenderLayer pCVR_SetRenderLayer;
static PFN_CVR_WaitComplete pCVR_WaitComplete;
static PFN_CVR_CreateSurface pCVR_CreateSurface;
static PFN_CVR_DestroySurface pCVR_DestroySurface;
static PFN_CVR_LockSurface pCVR_LockSurface;
static PFN_CVR_UnlockSurface pCVR_UnlockSurface;
static PFN_CVR_Render pCVR_Render;

static PFN_BSM_Init pBSM_Init;
static PFN_BSM_DeInit pBSM_DeInit;
static PFN_BSM_OutputSurf pBSM_OutputSurf;

static PFN_h264_dec_open pH264Open;
static PFN_h264_dec_header pH264Header;
static PFN_h264_dec_process pH264Process;
static PFN_h264_dec_surface_lock pH264SurfLock;
static PFN_h264_dec_surface_unlock pH264SurfUnlock;
static PFN_h264_dec_close pH264Close;

static C exePath[260];
static C outPath[260];
static C streamPath[260];
static C outBuf[OUT_BUF_CAP];
static U outLen, outHandle, ioError;
static C msgBuf[1024];
static U msgLen;
static const C *failStage;

static Version ver;
static Sys sys;
static Mem mem;

static B streamBuf[MAX_STREAM_BYTES];
static U streamLen, streamCrc;

static U hVR, hBSM, hH264;
static void *gVR;
static void *gCtx;
static void *gFbSurf;
static U gBsmInited;
static U gVidW, gVidH, gYStride, gUVStride, gVrFormatted;

static U gHwnd, gFontBig, gFontSmall;
static Class wc;
static Font lf;

enum { PHASE_BENCH = 0, PHASE_RATE = 1 };
static U phase, pressedBtn, verdict, timedout, userStop, closeRequested;
static U p1Ran, p1Decoded, p1Rendered, p1Ms, p1Fps10, p1DecMaxMs;
static U p2Ran, p2Decoded, p2Rendered, p2Ms, p2CpuValid, p2CpuPct, p2Late;
static U fbRan, fbDecoded, fbRendered, fbMs, fbFps10;
static const C *summaryStatus;

#define RGB_C(r, g, b) ((r) | ((g) << 8) | ((b) << 16))
#define COL_BG RGB_C(14, 22, 32)
#define COL_PANEL RGB_C(30, 45, 61)
#define COL_BRIGHT RGB_C(239, 246, 251)
#define COL_DIM RGB_C(173, 193, 213)
#define COL_AQUA RGB_C(91, 229, 192)
#define COL_GOLD RGB_C(255, 201, 119)

// Integer division without pulling in __aeabi_uidiv from compiler-rt.
static U udiv(U num, U den) {
    if (!den) return 0u;
    U q = 0u, r = 0u;
    for (I bit = 31; bit >= 0; bit--) {
        r = (r << 1) | ((num >> (U)bit) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1u << (U)bit);
        }
    }
    return q;
}

static void zero_bytes(void *ptr, U n) {
    B *p = (B *)ptr;
    for (U i = 0; i < n; i++) p[i] = 0;
}

static void copy_bytes(B *dst, const B *src, U n) {
    for (U i = 0; i < n; i++) dst[i] = src[i];
}

static U calc_crc32(const B *buf, U n) {
    U crc = 0xFFFFFFFFu;
    for (U i = 0; i < n; i++) {
        crc ^= (U)buf[i];
        for (U k = 0; k < 8u; k++) {
            crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static void flush_now(void) {
    if (!outHandle || outHandle == 0xffffffffu || ioError || !outLen) return;
    U bytes = outLen * 2u, count = 0;
    if (!WriteFile(outHandle, outBuf, bytes, &count, 0) || count != bytes) {
        ioError = 29u;
        failStage = L"Write";
        return;
    }
    outLen = 0;
    if (pFlushFileBuffers) pFlushFileBuffers(outHandle);
}

static void out_c(C c) {
    if (ioError) return;
    if (outLen >= OUT_BUF_CAP) flush_now();
    if (!ioError && outLen < OUT_BUF_CAP) outBuf[outLen++] = c;
    if (outLen >= 2048u) flush_now();
}

static void out_s(const C *s) {
    while (*s) out_c(*s++);
}

static void out_nl(void) {
    out_s(L"\r\n");
}

static void out_line(const C *s) {
    out_s(s);
    out_nl();
}

static void out_u(U n) {
    static const U d[10] = {
        1000000000u, 100000000u, 10000000u, 1000000u, 100000u,
        10000u, 1000u, 100u, 10u, 1u
    };
    I started = 0;
    for (U i = 0; i < 10u; i++) {
        C c = L'0';
        while (n >= d[i]) {
            n -= d[i];
            c++;
        }
        if (c != L'0' || started || i == 9u) {
            out_c(c);
            started = 1;
        }
    }
}

static void out_i(I v) {
    if (v < 0) {
        out_c(L'-');
        out_u((U)(-v));
    } else {
        out_u((U)v);
    }
}

static void out_hex(U v) {
    static const C hx[] = L"0123456789ABCDEF";
    out_s(L"0x");
    for (I shift = 28; shift >= 0; shift -= 4) {
        out_c(hx[(v >> (U)shift) & 15u]);
    }
}

static void out_field(const C *name, U val) {
    out_s(name);
    out_u(val);
}

static void out_ifield(const C *name, I val) {
    out_s(name);
    out_i(val);
}

static void out_fp10(const C *name, U v10) {
    U whole = udiv(v10, 10u);
    U frac = v10 - whole * 10u;
    out_s(name);
    out_u(whole);
    out_c(L'.');
    out_u(frac);
}

static void msg_c(C c) {
    if (msgLen < 1023u) msgBuf[msgLen++] = c;
}

static void msg_s(const C *s) {
    while (*s) msg_c(*s++);
}

static void msg_u(U n) {
    static const U d[10] = {
        1000000000u, 100000000u, 10000000u, 1000000u, 100000u,
        10000u, 1000u, 100u, 10u, 1u
    };
    I started = 0;
    for (U i = 0; i < 10u; i++) {
        C c = L'0';
        while (n >= d[i]) {
            n -= d[i];
            c++;
        }
        if (c != L'0' || started || i == 9u) {
            msg_c(c);
            started = 1;
        }
    }
}

static void msg_fp10(U v10) {
    U whole = udiv(v10, 10u);
    U frac = v10 - whole * 10u;
    msg_u(whole);
    msg_c(L'.');
    msg_u(frac);
}

static void msg_summary(void) {
    msgLen = 0;
    if (ver.size) {
        msg_s(L"OS "); msg_u(ver.major); msg_c(L'.'); msg_u(ver.minor);
        msg_s(L" build "); msg_u(ver.build);
    } else {
        msg_s(L"OS unknown");
    }
    msg_s(L"\r\nDisplay ");
    msg_u((U)GetSystemMetrics(0)); msg_s(L" x "); msg_u((U)GetSystemMetrics(1));
    msg_s(L"\r\nRAM MiB free/total ");
    msg_u(mem.freeRam >> 20); msg_c(L'/'); msg_u(mem.ram >> 20);
}

static U create_report_file(U dirLen) {
    static const C tmpl[] = L"H200.TXT";
    failStage = L"Path";
    if (dirLen <= 9u || dirLen + 16u > 260u || exePath[0] != L'\\') return 123u;
    if (!usb_path(exePath, dirLen)) return 123u;
    for (U i = 0; i < dirLen; i++) outPath[i] = exePath[i];
    for (U i = 0; tmpl[i]; i++) outPath[dirLen + i] = tmpl[i];
    outPath[dirLen + 8u] = 0;

    failStage = L"Create";
    for (U a = 0; a < 10u; a++) {
        for (U b = (a ? 0u : 1u); b < 10u; b++) {
            outPath[dirLen + 2u] = (C)(L'0' + a);
            outPath[dirLen + 3u] = (C)(L'0' + b);
            U h = CreateFileW(outPath, 0x40000000u, 0, 0, 1u, 0x80u, 0);
            if (h == 0xffffffffu) {
                U err = GetLastError();
                if (err == 80u || err == 183u) continue;
                return err ? err : 1u;
            }
            outHandle = h;
            return 0;
        }
    }
    return 80u;
}

static U load_stream_file(U dirLen) {
    static const C rel[] = L"CEVIDEO\\H264FULL.264";
    // exePath[0..dirLen] ends in "CEProbe\"; strip those 8 chars to reach the drive root.
    if (dirLen < 10u) return 0;
    U rootLen = dirLen - 8u;
    U rlen = 0;
    while (rel[rlen]) rlen++;
    if (rootLen + rlen + 1u >= 260u) return 0;
    for (U i = 0; i < rootLen; i++) streamPath[i] = exePath[i];
    for (U i = 0; i <= rlen; i++) streamPath[rootLen + i] = rel[i];

    out_s(L"STREAM_OPEN: path="); out_s(streamPath); out_nl();
    flush_now();

    U fd = CreateFileW(streamPath, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    if (fd == 0xffffffffu) {
        U err = GetLastError();
        out_field(L"STREAM_ERR: open=", err ? err : 1u); out_nl();
        flush_now();
        summaryStatus = L"Missing H264FULL.264";
        return 0;
    }

    U hi = 0;
    U sz = GetFileSize(fd, &hi);
    if (sz == 0xffffffffu || hi != 0 || sz == 0 || sz > MAX_STREAM_BYTES) {
        U err = GetLastError();
        out_field(L"STREAM_ERR: size=", sz);
        out_field(L" hi=", hi);
        out_field(L" err=", err);
        out_nl();
        flush_now();
        CloseHandle(fd);
        summaryStatus = L"Invalid H264FULL.264 size";
        return 0;
    }

    U got = 0;
    while (got < sz) {
        U chunk = sz - got;
        if (chunk > 32768u) chunk = 32768u;
        U n = 0;
        if (!ReadFile(fd, streamBuf + got, chunk, &n, 0) || !n) {
            U err = GetLastError();
            out_field(L"STREAM_ERR: read=", err ? err : 1u);
            out_field(L" got=", got);
            out_nl();
            flush_now();
            CloseHandle(fd);
            summaryStatus = L"Read H264FULL.264 failed";
            return 0;
        }
        got += n;
    }
    CloseHandle(fd);

    streamLen = got;
    streamCrc = calc_crc32(streamBuf, streamLen);
    out_field(L"STREAM: bytes=", streamLen);
    out_s(L" crc32="); out_hex(streamCrc);
    out_nl();
    flush_now();
    return 1u;
}

static void fill_box(U dc, I l, I t, I r, I b, U col) {
    Rect box = { l, t, r, b };
    U brush = CreateSolidBrush(col);
    if (brush) {
        FillRect(dc, &box, brush);
        DeleteObject(brush);
    }
}

static void draw_txt(U dc, I l, I t, I r, I b, U col, U font, const C *s) {
    Rect box = { l, t, r, b };
    U old = font ? SelectObject(dc, font) : 0;
    SetTextColor(dc, col);
    DrawTextW(dc, s, -1, &box, 0x825u);
    if (old) SelectObject(dc, old);
}

static const C *verdict_label(U v) {
    if (v == 1u) return L"正常流畅";
    if (v == 2u) return L"有画面卡顿";
    if (v == 3u) return L"花屏/偏色";
    if (v == 4u) return L"无画面/黑屏";
    return L"未选/跳过";
}

// Scratch buffer for formatting UI status strings cleanly without touching outBuf.
static C uiLine[128];
static U uiLineLen;
static void ui_c(C c) { if (uiLineLen < 127u) uiLine[uiLineLen++] = c; }
static void ui_s(const C *s) { while (*s) ui_c(*s++); }
static void ui_u(U n) {
    static const U d[10] = {
        1000000000u, 100000000u, 10000000u, 1000000u, 100000u,
        10000u, 1000u, 100u, 10u, 1u
    };
    I started = 0;
    for (U i = 0; i < 10u; i++) {
        C c = L'0';
        while (n >= d[i]) { n -= d[i]; c++; }
        if (c != L'0' || started || i == 9u) { ui_c(c); started = 1; }
    }
}
static void ui_fp10(U v10) {
    U w = udiv(v10, 10u);
    ui_u(w); ui_c(L'.'); ui_u(v10 - w * 10u);
}

static void paint_ui(U dc) {
    SetBkMode(dc, 1u);
    fill_box(dc, 0, 0, 800, 480, COL_BG);
    fill_box(dc, 40, 26, 46, 62, COL_AQUA);
    draw_txt(dc, 56, 16, 300, 74, COL_BRIGHT, gFontBig, L"CEProbe  3.7");
    draw_txt(dc, 340, 16, 760, 74, COL_DIM, gFontSmall, L"800 x 480   H.264 HW (MVED1 + DDRAW)");

    if (phase == PHASE_BENCH) {
        fill_box(dc, 40, 120, 760, 310, COL_PANEL);
        draw_txt(dc, 60, 145, 740, 215, COL_BRIGHT, gFontBig, L"正在运行 800x480 硬件 H.264 基准测试...");
        draw_txt(dc, 60, 225, 740, 285, COL_GOLD, gFontSmall, L"测试约 5~10 秒，点击屏幕可提前终止并保存");
        return;
    }

    fill_box(dc, 40, 90, 760, 214, COL_PANEL);
    uiLineLen = 0;
    if (p1Ran && p1Rendered) {
        ui_s(L"零拷贝 P1: 渲染 "); ui_u(p1Rendered); ui_s(L"/"); ui_u(p1Decoded);
        ui_s(L" 帧   |   "); ui_fp10(p1Fps10); ui_s(L" FPS   |   峰值 ");
        ui_u(p1DecMaxMs); ui_s(L" ms");
    } else if (fbRan) {
        ui_s(L"回退拷贝: 渲染 "); ui_u(fbRendered); ui_s(L"/"); ui_u(fbDecoded);
        ui_s(L" 帧   |   "); ui_fp10(fbFps10); ui_s(L" FPS");
    } else if (p1Ran) {
        ui_s(L"零拷贝 P1: 渲染 0/"); ui_u(p1Decoded);
        ui_s(L" 帧   |   峰值 "); ui_u(p1DecMaxMs); ui_s(L" ms");
    } else {
        ui_s(summaryStatus ? summaryStatus : L"硬件管线未能输出视频帧，请查看日志");
    }
    uiLine[uiLineLen] = 0;
    draw_txt(dc, 55, 100, 745, 154, (p1Rendered || fbRendered) ? COL_AQUA : COL_GOLD, gFontSmall, uiLine);

    uiLineLen = 0;
    if (p2Ran) {
        ui_s(L"限速 P2 (30 FPS): 渲染 "); ui_u(p2Rendered);
        ui_s(L" 帧   |   CPU ");
        if (p2CpuValid) { ui_u(p2CpuPct); ui_s(L"%"); }
        else ui_s(L"N/A");
        ui_s(L"   |   超时帧 "); ui_u(p2Late);
    } else if (fbRan) {
        ui_s(L"零拷贝 P1 未输出，已执行 LockSurface 拷贝回退");
    } else {
        ui_s(userStop ? L"用户提前停止" : L"可直接选择无画面或跳过保存报告");
    }
    uiLine[uiLineLen] = 0;
    draw_txt(dc, 55, 154, 745, 206, COL_BRIGHT, gFontSmall, uiLine);

    draw_txt(dc, 40, 226, 760, 276, COL_BRIGHT, gFontBig, L"刚才屏幕上实际看到的画面如何？（30 秒后跳过）");

    for (U i = 0; i < 4u; i++) {
        I x0 = (I)(40u + 182u * i);
        fill_box(dc, x0, 290, x0 + 174, 372, COL_PANEL);
        fill_box(dc, x0, 290, x0 + 174, 294, (i == 0u) ? COL_AQUA : COL_GOLD);
        draw_txt(dc, x0, 294, x0 + 174, 372, (i == 0u) ? COL_AQUA : COL_BRIGHT, gFontSmall, verdict_label(i + 1u));
    }

    fill_box(dc, 40, 396, 760, 456, COL_AQUA);
    draw_txt(dc, 40, 396, 760, 456, COL_BG, gFontBig, L"跳过评价并保存报告    SKIP & SAVE");
}

static U hit_rate(U packed) {
    I cx = (I)(packed & 65535u);
    I cy = (I)(packed >> 16);
    if (cx < 40 || cx >= 760) return 0u;
    if (cy >= 396 && cy < 456) return 5u;
    if (cy >= 290 && cy < 372) {
        for (U i = 0; i < 4u; i++) {
            I x0 = (I)(40u + 182u * i);
            if (cx >= x0 && cx < x0 + 174) return i + 1u;
        }
    }
    return 0u;
}

static I window_proc(U h, U msg, U w, U l) {
    if (msg == 15u) {
        U ps[32];
        U dc = BeginPaint(h, ps);
        if (dc) {
            paint_ui(dc);
            EndPaint(h, ps);
        }
        return 0;
    }
    if (msg == 20u) return 1;

    if (phase == PHASE_BENCH) {
        if (msg == 0x201u || (msg == 0x100u && w == 27u)) {
            userStop = 1u;
            return 0;
        }
        if (msg == 16u) {
            userStop = 1u;
            closeRequested = 1u;
            return 0;
        }
        if (msg == 2u) {
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(h, msg, w, l);
    }

    if (msg == 0x201u) {
        pressedBtn = hit_rate(l);
        return 0;
    }
    if (msg == 0x202u) {
        U key = hit_rate(l);
        if (key && key == pressedBtn) {
            verdict = (key <= 4u) ? key : 0u;
            DestroyWindow(h);
            return 0;
        }
        pressedBtn = 0u;
        return 0;
    }
    if (msg == 0x113u && w == 1u) {
        timedout = 1u;
        DestroyWindow(h);
        return 0;
    }
    if (msg == 16u || (msg == 0x100u && w == 27u)) {
        DestroyWindow(h);
        return 0;
    }
    if (msg == 2u) {
        KillTimer(h, 1u);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

static void pump_msgs(void) {
    U msg[16];
    for (U n = 0; n < 16u; n++) {
        if (!PeekMessageW(msg, 0, 0, 0, 1u)) break;
        if (msg[1] == 0x12u) {
            userStop = 1u;
            closeRequested = 1u;
            break;
        }
        DispatchMessageW(msg);
    }
}

static void sleep_pumped(U ms) {
    U start = GetTickCount();
    while (!userStop) {
        pump_msgs();
        if (userStop) break;
        U elapsed = GetTickCount() - start;
        if (elapsed >= ms) break;
        U rem = ms - elapsed;
        Sleep(rem > 10u ? 10u : rem);
    }
}

static void *resolve_req(U mod, const C *name, U *missing) {
    void *fn = mod ? GetProcAddressW(mod, name) : 0;
    if (!fn) {
        out_s(L"MISSING_PROC: "); out_s(name); out_nl();
        *missing = 1u;
    }
    return fn;
}

static U load_oem_stack(void) {
    static const C vrPath[] = L"\\StaticStore\\I9\\BHVidRenderer.dll";
    static const C bsmPath[] = L"\\StaticStore\\I9\\BHSurfMgr.dll";
    static const C h264Path[] = L"\\StaticStore\\I9\\Filters\\h264decdll.dll";

    // Strict dependency load order so BHSurfMgr and pvr_mved1 bind to the active instances.
    out_s(L"LOAD_VR: "); out_s(vrPath); out_nl(); flush_now();
    hVR = LoadLibraryW(vrPath);
    out_s(L"LOAD_VR_RES: handle="); out_hex(hVR);
    if (!hVR) out_field(L" err=", GetLastError());
    out_nl(); flush_now();
    if (!hVR) { summaryStatus = L"BHVidRenderer.dll load failed"; return 0; }

    out_s(L"LOAD_BSM: "); out_s(bsmPath); out_nl(); flush_now();
    hBSM = LoadLibraryW(bsmPath);
    out_s(L"LOAD_BSM_RES: handle="); out_hex(hBSM);
    if (!hBSM) out_field(L" err=", GetLastError());
    out_nl(); flush_now();
    if (!hBSM) { summaryStatus = L"BHSurfMgr.dll load failed"; return 0; }

    out_s(L"LOAD_H264: "); out_s(h264Path); out_nl(); flush_now();
    hH264 = LoadLibraryW(h264Path);
    out_s(L"LOAD_H264_RES: handle="); out_hex(hH264);
    if (!hH264) out_field(L" err=", GetLastError());
    out_nl(); flush_now();
    if (!hH264) { summaryStatus = L"h264decdll.dll load failed"; return 0; }

    U missMode1 = 0u, missFb = 0u;
    pCVR_CreateVideoRender = (PFN_CVR_CreateVideoRender)resolve_req(hVR, L"CVR_CreateVideoRender", &missMode1);
    pCVR_DeleteVideoRender = (PFN_CVR_DeleteVideoRender)resolve_req(hVR, L"CVR_DeleteVideoRender", &missMode1);
    pCVR_SetVideoFormat = (PFN_CVR_SetVideoFormat)resolve_req(hVR, L"CVR_SetVideoFormat", &missMode1);
    pCVR_SetDisplayMode = (PFN_CVR_SetDisplayMode)resolve_req(hVR, L"CVR_SetDisplayMode", &missMode1);
    pCVR_SetDstRect = (PFN_CVR_SetDstRect)resolve_req(hVR, L"CVR_SetDstRect", &missMode1);
    pCVR_SetRenderLayer = (PFN_CVR_SetRenderLayer)resolve_req(hVR, L"CVR_SetRenderLayer", &missMode1);
    pCVR_WaitComplete = (PFN_CVR_WaitComplete)resolve_req(hVR, L"CVR_WaitComplete", &missMode1);

    pCVR_CreateSurface = (PFN_CVR_CreateSurface)resolve_req(hVR, L"CVR_CreateSurface", &missFb);
    pCVR_DestroySurface = (PFN_CVR_DestroySurface)resolve_req(hVR, L"CVR_DestroySurface", &missFb);
    pCVR_LockSurface = (PFN_CVR_LockSurface)resolve_req(hVR, L"CVR_LockSurface", &missFb);
    pCVR_UnlockSurface = (PFN_CVR_UnlockSurface)resolve_req(hVR, L"CVR_UnlockSurface", &missFb);
    pCVR_Render = (PFN_CVR_Render)resolve_req(hVR, L"CVR_Render", &missFb);

    pBSM_Init = (PFN_BSM_Init)resolve_req(hBSM, L"BSM_Init", &missMode1);
    pBSM_DeInit = (PFN_BSM_DeInit)resolve_req(hBSM, L"BSM_DeInit", &missMode1);
    pBSM_OutputSurf = (PFN_BSM_OutputSurf)resolve_req(hBSM, L"BSM_OutputSurf", &missMode1);

    pH264Open = (PFN_h264_dec_open)resolve_req(hH264, L"h264_dec_open", &missMode1);
    pH264Header = (PFN_h264_dec_header)resolve_req(hH264, L"h264_dec_header", &missMode1);
    pH264Process = (PFN_h264_dec_process)resolve_req(hH264, L"h264_dec_process", &missMode1);
    pH264Close = (PFN_h264_dec_close)resolve_req(hH264, L"h264_dec_close", &missMode1);

    pH264SurfLock = (PFN_h264_dec_surface_lock)resolve_req(hH264, L"h264_dec_surface_lock", &missFb);
    pH264SurfUnlock = (PFN_h264_dec_surface_unlock)resolve_req(hH264, L"h264_dec_surface_unlock", &missFb);

    flush_now();
    if (missMode1) {
        summaryStatus = L"Missing required OEM exports";
        return 0;
    }
    return 1u;
}

static U init_renderer(void) {
    out_line(L"VR_CREATE_CALL"); flush_now();
    I rc = pCVR_CreateVideoRender(&gVR, gHwnd);
    out_ifield(L"VR_CREATE: rc=", rc);
    out_s(L" vr="); out_hex((U)gVR);
    out_nl(); flush_now();
    if (rc != 0 || !gVR) {
        summaryStatus = L"CVR_CreateVideoRender failed";
        return 0;
    }

    out_line(L"BSM_INIT_CALL"); flush_now();
    I brc = pBSM_Init(gVR);
    out_ifield(L"BSM_INIT: rc=", brc); out_nl(); flush_now();
    if (brc == 0) gBsmInited = 1u;
    return 1u;
}

static U format_renderer(U w, U h) {
    Rect srcRect = { 0, 0, (I)w, (I)h };
    U ySt = (w + 15u) & ~15u;
    U uvSt = ySt >> 1;

    out_field(L"VR_FMT_CALL: w=", w); out_field(L" h=", h); out_nl(); flush_now();
    I rcFmt = pCVR_SetVideoFormat(gVR, 1u, w, h, &srcRect, &ySt, &uvSt);
    I rcMode = pCVR_SetDisplayMode(gVR, 0u, 0u, 0u);
    // CVR_SetDstRect takes 4 IEEE-754 float args [0.0f, 0.0f, 1.0f, 1.0f].
    I rcRect = pCVR_SetDstRect(gVR, 0u, 0u, 0x3F800000u, 0x3F800000u);
    // CVR_SetRenderLayer takes layer=0 and a 64-bit double alpha (0.0 -> two 0u args).
    I rcLayer = pCVR_SetRenderLayer(gVR, 0u, 0u, 0u);

    out_ifield(L"VR_SETUP: fmtRc=", rcFmt);
    out_field(L" yStride=", ySt);
    out_field(L" uvStride=", uvSt);
    out_ifield(L" modeRc=", rcMode);
    out_ifield(L" rectRc=", rcRect);
    out_ifield(L" layerRc=", rcLayer);
    out_nl(); flush_now();

    if (rcFmt != 0) {
        summaryStatus = L"CVR_SetVideoFormat failed";
        return 0;
    }
    gVidW = w;
    gVidH = h;
    gYStride = ySt ? ySt : w;
    gUVStride = uvSt ? uvSt : (gYStride >> 1);
    gVrFormatted = 1u;
    return 1u;
}

static U open_and_header(U useSurfMgr, U *outW, U *outH) {
    H264DecParam hdr;
    zero_bytes(&hdr, sizeof(hdr));
    hdr.inBuf = streamBuf;
    hdr.inLen = streamLen;

    out_field(L"DEC_OPEN_CALL: surfMgr=", useSurfMgr); out_nl(); flush_now();
    gCtx = pH264Open(0u, 0u, useSurfMgr);
    out_field(L"DEC_OPEN: surfMgr=", useSurfMgr);
    out_s(L" ctx="); out_hex((U)gCtx);
    out_nl(); flush_now();
    if (!gCtx) {
        summaryStatus = L"h264_dec_open failed";
        return 0;
    }

    out_field(L"DEC_HDR_CALL: surfMgr=", useSurfMgr); out_nl(); flush_now();
    I hrc = pH264Header(gCtx, &hdr);
    out_ifield(L"DEC_HDR: rc=", hrc);
    out_field(L" w=", hdr.width);
    out_field(L" h=", hdr.height);
    out_nl(); flush_now();
    if (hrc != 0 || hdr.width < 16u || hdr.width > 1920u || hdr.height < 16u || hdr.height > 1088u) {
        summaryStatus = L"h264_dec_header failed";
        return 0;
    }
    *outW = hdr.width;
    *outH = hdr.height;
    return 1u;
}

static void close_decoder(void) {
    if (gCtx && pH264Close) {
        out_line(L"DEC_CLOSE_CALL"); flush_now();
        pH264Close(gCtx);
        out_line(L"DEC_CLOSE_OK"); flush_now();
        gCtx = 0;
    }
}

typedef struct {
    U passId;
    U targetFrames;
    U maxMs;
    U paceMs;
    U fallbackCopy;
    U logFirstFrames;
} PassCfg;

typedef struct {
    U decoded;
    U rendered;
    U nullSurf;
    U drainCount;
    U decSumMs;
    U decMaxMs;
    U renSumMs;
    U renMaxMs;
    U lateFrames;
    U totalMs;
    U idleValid;
    U idleMs;
    U cpuPct;
    U minFreeRam;
    I firstWaitErr;
    I firstOutErr;
    I lastProcRc;
} BenchStats;

static U copy_i420_to_cvr_and_render(BenchStats *st, U logPlanes, I *outWaitRc, I *outRenRc) {
    U planes[3];
    planes[0] = planes[1] = planes[2] = 0;
    I lockRc = pH264SurfLock(gCtx, 1u, 1u, planes);
    if (logPlanes) {
        out_ifield(L"FB0_LOCK: rc=", lockRc);
        out_s(L" y="); out_hex(planes[0]);
        out_s(L" u="); out_hex(planes[1]);
        out_s(L" v="); out_hex(planes[2]);
        out_nl(); flush_now();
    }
    if (lockRc != 0) {
        if (!st->firstOutErr) st->firstOutErr = lockRc;
        return 0;
    }

    U ok = 0;
    I vLockRc = pCVR_LockSurface(gVR, gFbSurf);
    if (vLockRc == 0) {
        B *dstBase = *(B **)((B *)gFbSurf + 4);
        const B *srcY = (const B *)planes[0];
        const B *srcU = (const B *)planes[1];
        const B *srcV = (const B *)planes[2];
        if (dstBase && srcY && srcU && srcV) {
            U srcYSt = (gVidW + 15u) & ~15u;
            U srcUVSt = srcYSt >> 1;
            U alignedH = (gVidH + 7u) & ~7u;
            U halfW = gVidW >> 1;
            U halfH = gVidH >> 1;

            B *dstY = dstBase;
            for (U row = 0; row < gVidH; row++) {
                copy_bytes(dstY + row * gYStride, srcY + row * srcYSt, gVidW);
            }
            B *dstU = dstBase + gYStride * alignedH;
            for (U row = 0; row < halfH; row++) {
                copy_bytes(dstU + row * gUVStride, srcU + row * srcUVSt, halfW);
            }
            B *dstV = dstU + gUVStride * (alignedH >> 1);
            for (U row = 0; row < halfH; row++) {
                copy_bytes(dstV + row * gUVStride, srcV + row * srcUVSt, halfW);
            }
            pCVR_UnlockSurface(gVR, gFbSurf);
            *outWaitRc = pCVR_WaitComplete(gVR);
            *outRenRc = pCVR_Render(gVR, gFbSurf, 0u);
            if (*outWaitRc != 0 && !st->firstWaitErr) st->firstWaitErr = *outWaitRc;
            if (*outRenRc == 0) ok = 1u;
            else if (!st->firstOutErr) st->firstOutErr = *outRenRc;
        } else {
            pCVR_UnlockSurface(gVR, gFbSurf);
            if (!st->firstOutErr) st->firstOutErr = -2;
        }
    } else {
        if (!st->firstOutErr) st->firstOutErr = vLockRc;
    }

    pH264SurfUnlock(gCtx);
    return ok;
}

static void run_decode_pass(const PassCfg *cfg, BenchStats *st) {
    zero_bytes(st, sizeof(*st));
    st->minFreeRam = 0xFFFFFFFFu;

    Mem curMem;
    curMem.size = sizeof(curMem);
    GlobalMemoryStatus(&curMem);
    if (curMem.freeRam < st->minFreeRam) st->minFreeRam = curMem.freeRam;

    U idle0 = pGetIdleTime ? pGetIdleTime() : 0xFFFFFFFFu;
    U passStart = GetTickCount();
    U offset = 0u;
    U draining = 0u;
    U consecEof = 0u;

    while (!userStop && st->decoded < cfg->targetFrames) {
        pump_msgs();
        if (userStop) break;
        if ((GetTickCount() - passStart) >= cfg->maxMs) break;

        if (!draining && offset >= streamLen) {
            if (st->decoded == 0u) break;
            offset = 0u;
        }

        U feedOff = (offset < streamLen) ? offset : 0u;
        U rem = streamLen - feedOff;
        H264DecParam p;
        p.field0 = 0u;
        p.width = gVidW;
        p.height = gVidH;
        p.inBuf = streamBuf + feedOff;
        p.inLen = rem;
        p.outSurf = 0;

        U t0 = GetTickCount();
        I rc = pH264Process(gCtx, &p);
        U t1 = GetTickCount();
        st->lastProcRc = rc;

        U consumed = 0u;
        if (!draining) {
            if (rc == 0 || rc == -11) {
                consecEof = 0u;
                consumed = p.inLen;
                if (consumed == 0u || consumed > rem) offset = streamLen;
                else offset += consumed;
            } else if (rc == -1) {
                consecEof++;
                if (consecEof >= 2u || st->decoded == 0u) break;
                offset = 0u;
                draining = 0u;
                continue;
            } else {
                break;
            }
        }

        if (rc == 0 || rc == -11) {
            U decMs = t1 - t0;
            U idx = st->decoded;
            st->decoded++;
            st->decSumMs += decMs;
            if (decMs > st->decMaxMs) st->decMaxMs = decMs;
            if (draining) st->drainCount++;

            I waitRc = 0, outRc = 0;
            U renOk = 0u;
            U tRen0 = GetTickCount();
            if (!cfg->fallbackCopy) {
                if (p.outSurf) {
                    waitRc = pCVR_WaitComplete(gVR);
                    outRc = pBSM_OutputSurf(p.outSurf, 0u);
                    if (waitRc != 0 && !st->firstWaitErr) st->firstWaitErr = waitRc;
                    if (outRc == 0) {
                        renOk = 1u;
                        st->rendered++;
                    } else if (!st->firstOutErr) {
                        st->firstOutErr = outRc;
                    }
                } else {
                    st->nullSurf++;
                }
            } else {
                if (copy_i420_to_cvr_and_render(st, idx == 0u, &waitRc, &outRc)) {
                    renOk = 1u;
                    st->rendered++;
                }
            }
            U t2 = GetTickCount();
            U renMs = t2 - tRen0;
            if (renOk || waitRc != 0 || outRc != 0) {
                st->renSumMs += renMs;
                if (renMs > st->renMaxMs) st->renMaxMs = renMs;
            }

            if (cfg->logFirstFrames && idx < 5u) {
                out_field(L"F", idx);
                out_ifield(L": rc=", rc);
                out_field(L" consumed=", consumed);
                out_field(L" w=", p.width);
                out_field(L" h=", p.height);
                out_s(L" surf="); out_hex((U)p.outSurf);
                out_field(L" decMs=", decMs);
                out_field(L" renMs=", renMs);
                out_ifield(L" waitRc=", waitRc);
                out_ifield(L" outRc=", outRc);
                out_nl();
                flush_now();
            }

            if (idx == 0u || (st->decoded & 15u) == 0u) {
                curMem.size = sizeof(curMem);
                GlobalMemoryStatus(&curMem);
                if (curMem.freeRam < st->minFreeRam) st->minFreeRam = curMem.freeRam;
            }

            if (cfg->paceMs) {
                U frameWorkMs = t2 - t0;
                if (frameWorkMs > cfg->paceMs) st->lateFrames++;
                U targetTick = passStart + st->decoded * cfg->paceMs;
                U now = GetTickCount();
                if ((I)(targetTick - now) > 0) {
                    sleep_pumped(targetTick - now);
                }
            }

            draining = (rc == -11) ? 1u : 0u;
        } else {
            break;
        }
    }

    st->totalMs = GetTickCount() - passStart;
    if (idle0 != 0xFFFFFFFFu && pGetIdleTime && st->totalMs > 0u) {
        U idle1 = pGetIdleTime();
        if (idle1 != 0xFFFFFFFFu) {
            U diff = idle1 - idle0;
            if (diff <= st->totalMs) {
                st->idleValid = 1u;
                st->idleMs = diff;
                st->cpuPct = udiv((st->totalMs - diff) * 100u, st->totalMs);
            }
        }
    }
}

static void log_pass_summary(const C *tag, const BenchStats *st) {
    U fps10 = st->totalMs ? udiv(st->rendered * 10000u, st->totalMs) : 0u;
    out_s(tag);
    out_field(L": decoded=", st->decoded);
    out_field(L" rendered=", st->rendered);
    out_field(L" nullSurf=", st->nullSurf);
    out_field(L" drain=", st->drainCount);
    out_field(L" ms=", st->totalMs);
    out_fp10(L" fps=", fps10);
    out_field(L" decSumMs=", st->decSumMs);
    out_field(L" decMaxMs=", st->decMaxMs);
    out_field(L" renSumMs=", st->renSumMs);
    out_field(L" renMaxMs=", st->renMaxMs);
    out_field(L" late=", st->lateFrames);
    if (st->idleValid) {
        out_field(L" idleMs=", st->idleMs);
        out_field(L" cpuBusyPct=", st->cpuPct);
    } else {
        out_s(L" idleMs=NA cpuBusyPct=NA");
    }
    out_field(L" minFreeRam=", st->minFreeRam);
    out_ifield(L" waitErr=", st->firstWaitErr);
    out_ifield(L" outErr=", st->firstOutErr);
    out_ifield(L" lastRc=", st->lastProcRc);
    out_nl();
    flush_now();
}

static void run_benchmark(void) {
    if (!load_oem_stack()) return;
    if (!init_renderer()) return;

    U w = 0u, h = 0u;
    U mode1Ready = open_and_header(1u, &w, &h);
    if (mode1Ready) mode1Ready = format_renderer(w, h);

    BenchStats st;
    if (mode1Ready && !userStop) {
        static const PassCfg p1Cfg = { 1u, PASS1_TARGET_FRAMES, PASS1_MAX_MS, 0u, 0u, 1u };
        out_line(L"PASS1_START"); flush_now();
        run_decode_pass(&p1Cfg, &st);
        p1Ran = 1u;
        p1Decoded = st.decoded;
        p1Rendered = st.rendered;
        p1Ms = st.totalMs;
        p1Fps10 = st.totalMs ? udiv(st.rendered * 10000u, st.totalMs) : 0u;
        p1DecMaxMs = st.decMaxMs;
        log_pass_summary(L"PASS1", &st);
    }

    if (mode1Ready && p1Rendered >= 10u && !userStop) {
        close_decoder();
        U w2 = 0u, h2 = 0u;
        if (open_and_header(1u, &w2, &h2)) {
            static const PassCfg p2Cfg = { 2u, PASS2_TARGET_FRAMES, PASS2_MAX_MS, PASS2_PACE_MS, 0u, 0u };
            out_line(L"PASS2_START"); flush_now();
            run_decode_pass(&p2Cfg, &st);
            p2Ran = 1u;
            p2Decoded = st.decoded;
            p2Rendered = st.rendered;
            p2Ms = st.totalMs;
            p2CpuValid = st.idleValid;
            p2CpuPct = st.cpuPct;
            p2Late = st.lateFrames;
            log_pass_summary(L"PASS2", &st);
        }
    }

    if ((!mode1Ready || p1Rendered == 0u) && !userStop) {
        close_decoder();
        if (pH264SurfLock && pH264SurfUnlock && pCVR_CreateSurface &&
            pCVR_DestroySurface && pCVR_LockSurface && pCVR_UnlockSurface && pCVR_Render) {
            U fbW = 0u, fbH = 0u;
            if (open_and_header(0u, &fbW, &fbH)) {
                if (!gVrFormatted || fbW != gVidW || fbH != gVidH) {
                    format_renderer(fbW, fbH);
                }
                if (gVrFormatted) {
                    I csRc = pCVR_CreateSurface(gVR, &gFbSurf, 1u);
                    out_ifield(L"FB_CREATE_SURF: rc=", csRc);
                    out_s(L" surf="); out_hex((U)gFbSurf);
                    out_nl(); flush_now();
                    if (csRc == 0 && gFbSurf) {
                        static const PassCfg fbCfg = { 3u, FALLBACK_TARGET_FRAMES, FALLBACK_MAX_MS, 0u, 1u, 0u };
                        out_line(L"FALLBACK_START"); flush_now();
                        run_decode_pass(&fbCfg, &st);
                        fbRan = 1u;
                        fbDecoded = st.decoded;
                        fbRendered = st.rendered;
                        fbMs = st.totalMs;
                        fbFps10 = st.totalMs ? udiv(st.rendered * 10000u, st.totalMs) : 0u;
                        log_pass_summary(L"FALLBACK", &st);
                    }
                }
            }
        } else {
            out_line(L"FALLBACK_SKIPPED: missing fallback exports");
            flush_now();
        }
    }
}

static void teardown_all(void) {
    out_line(L"TEARDOWN_START"); flush_now();
    if (gVR && pCVR_WaitComplete) pCVR_WaitComplete(gVR);
    if (gVR && gFbSurf && pCVR_DestroySurface) {
        pCVR_DestroySurface(gVR, gFbSurf);
        gFbSurf = 0;
    }
    close_decoder();
    if (gBsmInited && pBSM_DeInit) {
        pBSM_DeInit();
        gBsmInited = 0;
    }
    if (gVR && pCVR_DeleteVideoRender) {
        pCVR_DeleteVideoRender(gVR);
        gVR = 0;
    }
    if (hH264) { FreeLibrary(hH264); hH264 = 0; }
    if (hBSM) { FreeLibrary(hBSM); hBSM = 0; }
    if (hVR) { FreeLibrary(hVR); hVR = 0; }
    out_line(L"TEARDOWN_OK"); flush_now();
}

static void run_flow(U dirLen) {
    if (!load_stream_file(dirLen)) return;

    wc.proc = window_proc;
    wc.module = GetModuleHandleW(0);
    wc.name = L"CEProbe37";
    if (!RegisterClassW(&wc)) {
        out_field(L"WIN_ERR: RegisterClassW=", GetLastError()); out_nl(); flush_now();
        summaryStatus = L"RegisterClassW failed";
        return;
    }
    gHwnd = CreateWindowExW(0, wc.name, L"CEProbe 3.7", 0x80000000u, 0, 0, 800, 480, 0, 0, wc.module, 0);
    if (!gHwnd) {
        out_field(L"WIN_ERR: CreateWindowExW=", GetLastError()); out_nl(); flush_now();
        summaryStatus = L"CreateWindowExW failed";
        return;
    }

    lf.height = -26;
    lf.weight = 600;
    lf.options[3] = 1;
    gFontBig = CreateFontIndirectW(&lf);
    lf.height = -20;
    lf.weight = 400;
    gFontSmall = CreateFontIndirectW(&lf);

    phase = PHASE_BENCH;
    ShowWindow(gHwnd, 5u);
    UpdateWindow(gHwnd);
    pump_msgs();

    run_benchmark();
    teardown_all();

    if (!closeRequested) {
        phase = PHASE_RATE;
        InvalidateRect(gHwnd, 0, 1u);
        UpdateWindow(gHwnd);
        if (SetTimer(gHwnd, 1u, 30000u, 0)) {
            U msg[16];
            I ok;
            while ((ok = GetMessageW(msg, 0, 0, 0)) > 0) {
                DispatchMessageW(msg);
            }
            if (ok < 0) {
                out_field(L"WIN_ERR: GetMessageW=", GetLastError()); out_nl();
                DestroyWindow(gHwnd);
            }
        } else {
            out_line(L"WIN_ERR: SetTimer failed");
            DestroyWindow(gHwnd);
        }
    } else {
        DestroyWindow(gHwnd);
    }

    if (gFontBig) { DeleteObject(gFontBig); gFontBig = 0; }
    if (gFontSmall) { DeleteObject(gFontSmall); gFontSmall = 0; }
}

int entry(void) {
    U n = GetModuleFileNameW(0, exePath, 260u);
    if (n >= 260u) n = 0;
    exePath[n] = 0;

    ver.size = sizeof(ver);
    if (!GetVersionExW(&ver)) ver.size = 0;
    GetSystemInfo(&sys);
    mem.size = sizeof(mem);
    GlobalMemoryStatus(&mem);

    U dirLen = n;
    while (dirLen && exePath[dirLen - 1u] != L'\\') dirLen--;

    U err = create_report_file(dirLen);
    if (!err) {
        U core = GetModuleHandleW(L"coredll.dll");
        if (core) {
            pFlushFileBuffers = (PFN_FlushFileBuffers)GetProcAddressW(core, L"FlushFileBuffers");
            pGetIdleTime = (PFN_GetIdleTime)GetProcAddressW(core, L"GetIdleTime");
        }
        failStage = L"Write";
        out_c(0xFEFF);
        out_line(L"CEProbe 3.7 ARM / 800x480 H.264 HW Decode + DirectDraw Overlay Bench");
        if (ver.size) {
            out_field(L"OS ", ver.major); out_field(L".", ver.minor); out_field(L" build ", ver.build);
        } else {
            out_s(L"OS unknown");
        }
        out_field(L"\r\nDisplay ", (U)GetSystemMetrics(0)); out_field(L" x ", (U)GetSystemMetrics(1));
        out_field(L"\r\nRAM MiB free/total ", mem.freeRam >> 20); out_field(L"/", mem.ram >> 20);
        out_s(L"\r\nEXE: "); out_line(exePath);
        flush_now();

        if (!ioError) {
            run_flow(dirLen);
            out_field(L"USER_STOP=", userStop);
            out_field(L" TIMEOUT=", timedout);
            out_field(L" VERDICT=", verdict);
            out_s(L" ("); out_s(verdict_label(verdict)); out_line(L")");
            out_line(L"[END]");
            flush_now();
        }
        err = ioError;
        if (!CloseHandle(outHandle) && !err) {
            failStage = L"Close";
            err = GetLastError();
            if (!err) err = 1u;
        }
        outHandle = 0;
    }

    if (timedout) return 0;

    msg_summary();
    if (err) {
        msg_s(L"\r\n");
        msg_s(failStage ? failStage : L"File");
        msg_s(L" error ");
        msg_u(err);
    } else {
        msg_s(L"\r\nSaved: ");
        msg_s(outPath + dirLen);
        if (p1Ran && p1Rendered) {
            msg_s(L"\r\nP1 "); msg_u(p1Rendered); msg_s(L"/"); msg_u(p1Decoded);
            msg_s(L" @ "); msg_fp10(p1Fps10); msg_s(L" fps");
            if (p2Ran) {
                msg_s(L"\r\nP2 "); msg_u(p2Rendered); msg_s(L" @ 30fps");
                if (p2CpuValid) { msg_s(L" CPU "); msg_u(p2CpuPct); msg_c(L'%'); }
            }
        } else if (fbRan) {
            msg_s(L"\r\nFallback "); msg_u(fbRendered); msg_s(L"/"); msg_u(fbDecoded);
            msg_s(L" @ "); msg_fp10(fbFps10); msg_s(L" fps");
        } else if (p1Ran) {
            msg_s(L"\r\nP1 0/"); msg_u(p1Decoded); msg_s(L" rendered");
        } else if (summaryStatus) {
            msg_s(L"\r\n"); msg_s(summaryStatus);
        }
        msg_s(L"\r\nVerdict: "); msg_s(verdict_label(verdict));
    }
    msgBuf[msgLen] = 0;
    MessageBoxW(0, msgBuf, CAP, 0x40000u);
    return 0;
}
