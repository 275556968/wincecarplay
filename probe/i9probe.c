/* Standalone read-only WinCE 6 ARM probe for CEProbe 6.93 SD (I9PROBE.EXE).
   NEVER writes to \StaticStore\I9\.
   Read-only collects:
     1) CPU ARMv6 SIMD read-only capability flag & SYSTEM_INFO
     2) Running process list via toolhelp.dll (dynamic LoadLibraryW)
     3) \StaticStore\I9\ directory listing and .ini file inventory (root + 1-level subdirs)
     4) Per-second foreground window title, class name, HWND, and PID for 30 s
        (so the user can press the steering-wheel Bluetooth button and capture the target window)
   Writes output strictly to \Storage Card\CEProbe\I9PROBE.TXT (UTF-16LE with BOM). */

typedef unsigned int U;
typedef unsigned short C;
typedef unsigned char B;
typedef int I;

#define BAD ((U)0xffffffffu)
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define TH32CS_SNAPPROCESS 0x00000002u
#define PF_ARM_V5 16u
#define PF_ARM_V6 18u

typedef struct {
    U dwFileAttributes;
    U ftCreateLo, ftCreateHi;
    U ftAccessLo, ftAccessHi;
    U ftWriteLo, ftWriteHi;
    U nFileSizeHigh;
    U nFileSizeLow;
    U dwOID;
    C cFileName[260];
} Win32FindDataW;

typedef struct {
    U dwSize;
    U cntUsage;
    U th32ProcessID;
    U th32DefaultHeapID;
    U th32ModuleID;
    U cntThreads;
    U th32ParentProcessID;
    I pcPriClassBase;
    U dwFlags;
    C szExeFile[260];
    U th32MemoryBase;
    U th32AccessKey;
} ProcessEntry32W;

typedef struct {
    C wProcessorArchitecture;
    C wReserved;
    U dwPageSize;
    U lpMinAddr;
    U lpMaxAddr;
    U dwActiveProcessorMask;
    U dwNumberOfProcessors;
    U dwProcessorType;
    U dwAllocationGranularity;
    C wProcessorLevel;
    C wProcessorRevision;
} SystemInfoCE;

typedef struct {
    I left, top, right, bottom;
} RectCE;

typedef struct {
    U hwnd, msg, wParam, lParam, time;
    I ptX, ptY;
} MsgCE;

typedef struct {
    U style;
    I (*wndProc)(U, U, U, U);
    I cbClsExtra, cbWndExtra;
    U hInstance, hIcon, hCursor, hbrBackground;
    const C *lpszMenuName;
    const C *lpszClassName;
} WndClassWCE;

typedef struct {
    U hdc;
    I fErase;
    RectCE rcPaint;
    I fRestore, fIncUpdate;
    B rgbReserved[32];
} PaintStructCE;

extern U GetModuleHandleW(const C *);
extern U LoadLibraryW(const C *);
extern I FreeLibrary(U);
extern void *GetProcAddressW(U, const C *);
extern U GetTickCount(void);
extern void Sleep(U);
extern void GetSystemInfo(SystemInfoCE *);
extern U FindFirstFileW(const C *, Win32FindDataW *);
extern I FindNextFileW(U, Win32FindDataW *);
extern I FindClose(U);
extern U CreateFileW(const C *, U, U, void *, U, U, U);
extern I WriteFile(U, const void *, U, U *, void *);
extern I ReadFile(U, void *, U, U *, void *);
extern I CloseHandle(U);
extern U GetForegroundWindow(void);
extern I GetWindowTextW(U, C *, I);
extern I GetClassNameW(U, C *, I);
extern U GetWindowThreadProcessId(U, U *);
extern U RegisterClassW(const WndClassWCE *);
extern U CreateWindowExW(U, const C *, const C *, U, I, I, I, I, U, U, U, void *);
extern I ShowWindow(U, I);
extern I UpdateWindow(U);
extern I DestroyWindow(U);
extern I InvalidateRect(U, const RectCE *, I);
extern U SetTimer(U, U, U, void *);
extern I KillTimer(U, U);
extern I GetMessageW(MsgCE *, U, U, U);
extern I TranslateMessage(const MsgCE *);
extern I DispatchMessageW(const MsgCE *);
extern void PostQuitMessage(I);
extern I DefWindowProcW(U, U, U, U);
extern U BeginPaint(U, PaintStructCE *);
extern I EndPaint(U, const PaintStructCE *);
extern U CreateSolidBrush(U);
extern I DeleteObject(U);
extern I FillRect(U, const RectCE *, U);
extern I SetBkMode(U, I);
extern U SetTextColor(U, U);
extern I DrawTextW(U, const C *, I, RectCE *, U);

static const C OUT_PATH[] = L"\\Storage Card\\CEProbe\\I9PROBE.TXT";
static const C I9_ROOT[]  = L"\\StaticStore\\I9";

static C outBuf[65536];
static U outLen;
static U startTick;
static U fgSamples;
static U probeDone;
static U saveOk;
static U cpuArmV6Simd;
static U procCount;
static U i9ItemCount;
static U i9IniCount;

static void wipe_bytes(void *p, U n) {
    B *b = (B *)p;
    while (n--) *b++ = 0;
}

static void putc16(C ch) {
    if (outLen + 1u < (U)(sizeof(outBuf) / sizeof(outBuf[0]))) {
        outBuf[outLen++] = ch;
    }
}

static void puts16(const C *s) {
    if (!s) return;
    while (*s) putc16(*s++);
}

static void putu(U v) {
    static const U pow10[10] = {
        1000000000u, 100000000u, 10000000u, 1000000u, 100000u,
        10000u, 1000u, 100u, 10u, 1u
    };
    U started = 0u;
    for (U i = 0u; i < 10u; i++) {
        U p = pow10[i];
        U d = 0u;
        while (v >= p) { v -= p; d++; }
        if (d || started || i == 9u) {
            putc16((C)(L'0' + d));
            started = 1u;
        }
    }
}

static void puthex(U v) {
    static const C hx[] = L"0123456789ABCDEF";
    puts16(L"0x");
    for (I s = 28; s >= 0; s -= 4) {
        putc16(hx[(v >> (U)s) & 0xFu]);
    }
}

static U wlen(const C *s) {
    U n = 0u;
    if (!s) return 0u;
    while (s[n]) n++;
    return n;
}

static C to_lower16(C ch) {
    if (ch >= L'A' && ch <= L'Z') return (C)(ch + (L'a' - L'A'));
    return ch;
}

static I ends_with_ini(const C *s) {
    U n = wlen(s);
    if (n < 4u) return 0;
    return s[n - 4u] == L'.' &&
           to_lower16(s[n - 3u]) == L'i' &&
           to_lower16(s[n - 2u]) == L'n' &&
           to_lower16(s[n - 1u]) == L'i';
}

static I is_dot_dir(const C *s) {
    if (s[0] == L'.' && s[1] == 0) return 1;
    if (s[0] == L'.' && s[1] == L'.' && s[2] == 0) return 1;
    return 0;
}

static void copy_path(C *dst, U cap, const C *a, const C *b, const C *c) {
    U i = 0u;
    const C *parts[3] = { a, b, c };
    for (U k = 0u; k < 3u; k++) {
        const C *p = parts[k];
        if (!p) continue;
        while (*p && i + 1u < cap) dst[i++] = *p++;
    }
    dst[i] = 0;
}

static void collect_cpu_info(void) {
    SystemInfoCE si;
    wipe_bytes(&si, sizeof(si));
    GetSystemInfo(&si);

    U pf_api = 0u, arm_v5 = 0u, arm_v6 = 0u;
    U core = GetModuleHandleW(L"coredll.dll");
    if (core) {
        typedef I (*FnIsPF)(U);
        FnIsPF fn = (FnIsPF)GetProcAddressW(core, L"IsProcessorFeaturePresent");
        if (fn) {
            pf_api = 1u;
            arm_v5 = fn(PF_ARM_V5) ? 1u : 0u;
            arm_v6 = fn(PF_ARM_V6) ? 1u : 0u;
        }
    }
    /* Read-only ARMv6 SIMD indicator: true if PF_ARM_V6 is reported or arch level >= 6. */
    cpuArmV6Simd = (arm_v6 || (si.wProcessorArchitecture == 5u && si.wProcessorLevel >= 6u)) ? 1u : 0u;

    puts16(L"[CPU]\r\n");
    puts16(L"cpuArmV6Simd="); putu(cpuArmV6Simd);
    puts16(L" pfApi="); putu(pf_api);
    puts16(L" pfArmV5="); putu(arm_v5);
    puts16(L" pfArmV6="); putu(arm_v6);
    puts16(L" arch="); putu(si.wProcessorArchitecture);
    puts16(L" procType="); putu(si.dwProcessorType);
    puts16(L" level="); putu(si.wProcessorLevel);
    puts16(L" rev="); puthex(si.wProcessorRevision);
    puts16(L" cpus="); putu(si.dwNumberOfProcessors);
    puts16(L"\r\n\r\n");
}

static void collect_processes(void) {
    puts16(L"[PROCESSES]\r\n");
    U th = LoadLibraryW(L"toolhelp.dll");
    if (!th) {
        puts16(L"toolhelp=unavailable\r\n\r\n");
        return;
    }
    typedef U (*FnSnap)(U, U);
    typedef I (*FnProc)(U, ProcessEntry32W *);
    typedef I (*FnCloseSnap)(U);
    FnSnap snapFn = (FnSnap)GetProcAddressW(th, L"CreateToolhelp32Snapshot");
    FnProc firstFn = (FnProc)GetProcAddressW(th, L"Process32First");
    FnProc nextFn = (FnProc)GetProcAddressW(th, L"Process32Next");
    FnCloseSnap closeFn = (FnCloseSnap)GetProcAddressW(th, L"CloseToolhelp32Snapshot");
    if (!snapFn || !firstFn || !nextFn || !closeFn) {
        puts16(L"toolhelp=missing_exports\r\n\r\n");
        FreeLibrary(th);
        return;
    }
    U snap = snapFn(TH32CS_SNAPPROCESS, 0u);
    if (snap == BAD || snap == 0u) {
        puts16(L"toolhelp=snapshot_failed\r\n\r\n");
        FreeLibrary(th);
        return;
    }
    ProcessEntry32W pe;
    wipe_bytes(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (firstFn(snap, &pe)) {
        do {
            procCount++;
            puts16(L"pid="); puthex(pe.th32ProcessID);
            puts16(L" threads="); putu(pe.cntThreads);
            puts16(L" exe="); puts16(pe.szExeFile);
            puts16(L"\r\n");
            pe.dwSize = sizeof(pe);
        } while (nextFn(snap, &pe));
    }
    closeFn(snap);
    FreeLibrary(th);
    puts16(L"processCount="); putu(procCount);
    puts16(L"\r\n\r\n");
}

static void scan_i9_subdir_ini(const C *subName) {
    C pat[320];
    Win32FindDataW fd;
    copy_path(pat, 320u, I9_ROOT, L"\\", subName);
    U cur = wlen(pat);
    if (cur + 3u < 320u) {
        pat[cur] = L'\\'; pat[cur + 1u] = L'*'; pat[cur + 2u] = 0;
    }
    U h = FindFirstFileW(pat, &fd);
    if (h == BAD) return;
    do {
        if (is_dot_dir(fd.cFileName)) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && ends_with_ini(fd.cFileName)) {
            i9IniCount++;
            puts16(L"INI "); puts16(subName); putc16(L'\\'); puts16(fd.cFileName);
            puts16(L" size="); putu(fd.nFileSizeLow);
            puts16(L"\r\n");
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void collect_i9_readonly(void) {
    static C subDirs[32][128];
    U subCount = 0u;
    C pat[64];
    Win32FindDataW fd;

    puts16(L"[STATICSTORE_I9_READONLY]\r\n");
    copy_path(pat, 64u, I9_ROOT, L"\\*", 0);
    U h = FindFirstFileW(pat, &fd);
    if (h == BAD) {
        puts16(L"i9Dir=not_found_or_empty\r\n\r\n");
        return;
    }
    do {
        if (is_dot_dir(fd.cFileName)) continue;
        i9ItemCount++;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            puts16(L"DIR  "); puts16(fd.cFileName); puts16(L"\r\n");
            if (subCount < 32u) {
                copy_path(subDirs[subCount], 128u, fd.cFileName, 0, 0);
                subCount++;
            }
        } else {
            puts16(L"FILE "); puts16(fd.cFileName);
            puts16(L" size="); putu(fd.nFileSizeLow);
            puts16(L" attr="); puthex(fd.dwFileAttributes);
            puts16(L"\r\n");
            if (ends_with_ini(fd.cFileName)) {
                i9IniCount++;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    puts16(L"[STATICSTORE_I9_SUBDIR_INI]\r\n");
    for (U i = 0u; i < subCount; i++) {
        scan_i9_subdir_ini(subDirs[i]);
    }
    puts16(L"i9ItemCount="); putu(i9ItemCount);
    puts16(L" i9IniCount="); putu(i9IniCount);
    puts16(L"\r\n\r\n");
}

static void sample_foreground_window(void) {
    U fg = GetForegroundWindow();
    U pid = 0u;
    C cls[128], title[128];
    cls[0] = 0;
    title[0] = 0;
    if (fg) {
        (void)GetClassNameW(fg, cls, 127);
        (void)GetWindowTextW(fg, title, 127);
        (void)GetWindowThreadProcessId(fg, &pid);
    }
    fgSamples++;
    puts16(L"t="); putu(GetTickCount() - startTick);
    puts16(L"ms hwnd="); puthex(fg);
    puts16(L" pid="); puthex(pid);
    puts16(L" class="); puts16(cls[0] ? cls : L"(none)");
    puts16(L" title="); puts16(title[0] ? title : L"(none)");
    puts16(L"\r\n");
}

static void write_probe_report(void) {
    puts16(L"fgSamples="); putu(fgSamples);
    puts16(L"\r\n[END]\r\n");

    U f = CreateFileW(OUT_PATH, 0x40000000u, 0u, 0, 2u, 0x80u, 0);
    if (f == BAD) {
        saveOk = 0u;
        return;
    }
    U bytes = outLen * 2u;
    U written = 0u;
    I wok = WriteFile(f, outBuf, bytes, &written, 0);
    CloseHandle(f);
    if (!wok || written != bytes) {
        saveOk = 0u;
        return;
    }
    /* Read-back verify BOM and byte count. */
    U rf = CreateFileW(OUT_PATH, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    if (rf == BAD) {
        saveOk = 0u;
        return;
    }
    C bom = 0u;
    U rcnt = 0u;
    I rok = ReadFile(rf, &bom, 2u, &rcnt, 0);
    CloseHandle(rf);
    saveOk = (rok && rcnt == 2u && bom == 0xFEFFu) ? 1u : 0u;
}

static void paint_probe(U h) {
    PaintStructCE ps;
    U dc = BeginPaint(h, &ps);
    if (!dc) return;
    RectCE rc = { 0, 0, 800, 480 };
    U br = CreateSolidBrush(0x0018100Bu);
    if (br) {
        FillRect(dc, &rc, br);
        DeleteObject(br);
    }
    SetBkMode(dc, 1);
    SetTextColor(dc, 0x00FCF5EEu);
    RectCE r1 = { 40, 80, 760, 160 };
    DrawTextW(dc, L"CEProbe 6.93 只读探测器 (I9PROBE)", -1, &r1, 0x25u);

    SetTextColor(dc, 0x00B2D63Au);
    RectCE r2 = { 40, 170, 760, 260 };
    if (!probeDone) {
        DrawTextW(dc, L"请按方向盘蓝牙键，正在每秒只读记录前台窗口 (30秒)…\r\n轻触屏幕可提前结束并保存报告", -1, &r2, 0x11u);
    } else if (saveOk) {
        DrawTextW(dc, L"只读采集完成！已保存至 \\Storage Card\\CEProbe\\I9PROBE.TXT\r\n轻触屏幕退出", -1, &r2, 0x11u);
    } else {
        DrawTextW(dc, L"采集完成，但写入测试卡 I9PROBE.TXT 失败\r\n请确认 SD 卡未写保护后重试，轻触退出", -1, &r2, 0x11u);
    }
    EndPaint(h, &ps);
}

static I wnd_proc(U h, U msg, U w, U l) {
    (void)l;
    if (msg == 0x000Fu) { /* WM_PAINT */
        paint_probe(h);
        return 0;
    }
    if (msg == 0x0113u && w == 1u) { /* WM_TIMER */
        if (!probeDone) {
            sample_foreground_window();
            if (fgSamples >= 30u) {
                KillTimer(h, 1u);
                probeDone = 1u;
                write_probe_report();
                InvalidateRect(h, 0, 0);
            }
        }
        return 0;
    }
    if (msg == 0x0201u || (msg == 0x0100u && w == 27u)) { /* WM_LBUTTONDOWN / ESC */
        if (!probeDone) {
            KillTimer(h, 1u);
            probeDone = 1u;
            write_probe_report();
            InvalidateRect(h, 0, 0);
        } else {
            DestroyWindow(h);
        }
        return 0;
    }
    if (msg == 0x0002u) { /* WM_DESTROY */
        KillTimer(h, 1u);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

void entry(void) {
    outLen = 0u;
    fgSamples = 0u;
    probeDone = 0u;
    saveOk = 0u;
    procCount = 0u;
    i9ItemCount = 0u;
    i9IniCount = 0u;
    startTick = GetTickCount();

    putc16(0xFEFFu);
    puts16(L"CEProbe 6.93 Read-Only Probe (I9PROBE)\r\n");
    puts16(L"mode=read_only_never_writes_StaticStore_I9\r\n\r\n");

    collect_cpu_info();
    collect_processes();
    collect_i9_readonly();
    puts16(L"[FOREGROUND_WINDOWS_1HZ]\r\n");
    sample_foreground_window();

    U inst = GetModuleHandleW(0);
    WndClassWCE wc;
    wipe_bytes(&wc, sizeof(wc));
    wc.wndProc = wnd_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"CEProbeI9RO693";
    (void)RegisterClassW(&wc);

    U hwnd = CreateWindowExW(0u, L"CEProbeI9RO693", L"CEProbe I9 Probe",
                             0x90000000u, 0, 0, 800, 480, 0u, 0u, inst, 0);
    if (!hwnd) {
        /* Headless fallback: sample 5 seconds without UI and write report. */
        for (U i = 0u; i < 4u; i++) {
            Sleep(1000u);
            sample_foreground_window();
        }
        probeDone = 1u;
        write_probe_report();
        return;
    }
    ShowWindow(hwnd, 5);
    UpdateWindow(hwnd);
    (void)SetTimer(hwnd, 1u, 1000u, 0);

    MsgCE m;
    while (GetMessageW(&m, 0u, 0u, 0u) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}
