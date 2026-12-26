// CEProbe 3.5: Read-only WinCE ARM H.264 / video decoder & player probe.
// Writes only \USB Disk\CEProbe\DC01.TXT..DC99.TXT. Never modifies car files or registry.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C) == 2 && sizeof(void *) == 4, "requires 32-bit target and UTF-16");

#include "usb.h"

#define CAP L"CEProbe 3.5  |  Decode"
#define MAX_CHARS 262144u
#define OUT_BUF_CAP 4096u

typedef struct { U size, major, minor, build, platform; C csd[128]; } Version;
typedef struct {
    W arch, reserved;
    U page, low, high, mask, cores, type, granularity;
    W level, revision;
} Sys;
typedef struct { U size, load, ram, freeRam, page, freePage, virt, freeVirt; } Mem;
typedef struct { U attributes, times[6], high, low, oid; C name[260]; } Find;
typedef struct {
    U dwSize, cntUsage, pid, heapId, modId, threads, parentPid, prio, flags;
    C exe[260];
    U memBase, accessKey;
} Proc32;

_Static_assert(sizeof(Version) == 276 && sizeof(Sys) == 36 && sizeof(Mem) == 32, "CE ABI");
_Static_assert(sizeof(Find) == 560, "CE find data");
_Static_assert(sizeof(Proc32) == 564, "CE PROCESSENTRY32");

extern U CloseHandle(U);
extern U CreateFileW(const C *, U, U, void *, U, U, void *);
extern U FindClose(U);
extern U FindFirstFileW(const C *, Find *);
extern U FindNextFileW(U, Find *);
extern U GetFileSize(U, U *);
extern U GetLastError(void);
extern U GetModuleFileNameW(void *, C *, U);
extern U GetModuleHandleW(const C *);
extern void *GetProcAddressW(U, const C *);
extern void GetSystemInfo(Sys *);
extern int GetSystemMetrics(int);
extern U GetVersionExW(Version *);
extern void GlobalMemoryStatus(Mem *);
extern int MessageBoxW(void *, const C *, const C *, U);
extern U ReadFile(U, void *, U, U *, void *);
extern U SetFilePointer(U, int, int *, U);
extern U WriteFile(U, const void *, U, U *, void *);

typedef U (*PFN_FlushFileBuffers)(U);
typedef U (*PFN_LoadLibraryW)(const C *);
typedef U (*PFN_LoadLibraryExW)(const C *, U, U);
typedef U (*PFN_FreeLibrary)(U);
typedef U (*PFN_RegOpenKeyExW)(U, const C *, U, U, U *);
typedef U (*PFN_RegEnumKeyExW)(U, U, C *, U *, U *, C *, U *, void *);
typedef U (*PFN_RegQueryValueExW)(U, const C *, U *, U *, void *, U *);
typedef U (*PFN_RegCloseKey)(U);
typedef U (*PFN_CreateToolhelp32Snapshot)(U, U);
typedef U (*PFN_Process32First)(U, Proc32 *);
typedef U (*PFN_Process32Next)(U, Proc32 *);
typedef U (*PFN_CloseToolhelp32Snapshot)(U);

static PFN_FlushFileBuffers pFlushFileBuffers;
static PFN_LoadLibraryW pLoadLibraryW;
static PFN_LoadLibraryExW pLoadLibraryExW;
static PFN_FreeLibrary pFreeLibrary;
static PFN_RegOpenKeyExW pRegOpen;
static PFN_RegEnumKeyExW pRegEnumK;
static PFN_RegQueryValueExW pRegQuery;
static PFN_RegCloseKey pRegClose;

static C exePath[260];
static C outPath[260];
static C outBuf[OUT_BUF_CAP];
static U outLen, totalChars, outHandle, ioError, truncated;
static C msgBuf[1024];
static U msgLen;
static const C *failStage;

static Version ver;
static Sys sys;
static Mem mem;

static C regDlls[16][260];
static U regDllCount;

static C candPaths[32][260];
static B candPrio[32];
static U candCount;

static C seenPaths[64][260];
static U seenCount;

static C dirQueue[32][260];
static B dirDepth[32];

static B secBuf[2560];
static B optBuf[512];
static B peHdr[64];
static B peWork[2048];

static void zero_mem(void *dst, U n) {
    B *p = (B *)dst;
    for (U i = 0; i < n; i++) p[i] = 0;
}

static U wlen(const C *s) {
    U n = 0;
    while (s[n]) n++;
    return n;
}

static void wcopy(C *dst, const C *src, U maxChars) {
    if (!maxChars) return;
    U i = 0;
    while (i + 1 < maxChars && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static int wcat(C *dst, const C *src, U maxChars) {
    U n = wlen(dst);
    U i = 0;
    while (src[i]) {
        if (n + 1 >= maxChars) {
            dst[n] = 0;
            return 0;
        }
        dst[n++] = src[i++];
    }
    dst[n] = 0;
    return 1;
}

static int weq_ci(const C *a, const C *b) {
    while (*a || *b) {
        if (upper(*a++) != upper(*b++)) return 0;
    }
    return 1;
}

static char upper_a(char c) {
    return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
}

static int aeq_ci(const char *a, const char *b) {
    while (*a || *b) {
        if (upper_a(*a++) != upper_a(*b++)) return 0;
    }
    return 1;
}

static int wcontains_ci(const C *hay, const char *needle) {
    for (U i = 0; hay[i]; i++) {
        U j = 0;
        while (needle[j]) {
            C hc = hay[i + j];
            if (!hc || hc >= 128) break;
            if (upper((C)hc) != upper((C)(B)needle[j])) break;
            j++;
        }
        if (!needle[j]) return 1;
    }
    return 0;
}

static int wends_ci(const C *s, const char *suffix) {
    U sl = wlen(s), nl = 0;
    while (suffix[nl]) nl++;
    if (sl < nl) return 0;
    U off = sl - nl;
    for (U i = 0; i < nl; i++) {
        if (upper(s[off + i]) != upper((C)(B)suffix[i])) return 0;
    }
    return 1;
}

static void flush_now(void) {
    if (!outHandle || outHandle == 0xffffffffu || ioError || !outLen) return;
    U bytes = outLen * 2u, count = 0;
    if (!WriteFile(outHandle, outBuf, bytes, &count, 0) || count != bytes) {
        ioError = 29;
        failStage = L"Write";
        return;
    }
    outLen = 0;
    if (pFlushFileBuffers) pFlushFileBuffers(outHandle);
}

static void raw_put(C c) {
    if (ioError) return;
    if (outLen >= OUT_BUF_CAP) flush_now();
    if (!ioError && outLen < OUT_BUF_CAP) outBuf[outLen++] = c;
}

static void out_c(C c) {
    if (ioError || truncated) return;
    if (totalChars >= MAX_CHARS - 20u) {
        static const C truncMsg[] = L"\r\n[TRUNCATED]\r\n";
        truncated = 1;
        for (U i = 0; truncMsg[i]; i++) raw_put(truncMsg[i]);
        flush_now();
        return;
    }
    totalChars++;
    raw_put(c);
    if (outLen >= 2048u) flush_now();
}

static void out_s(const C *s) {
    while (*s) out_c(*s++);
}

static void out_clean_w(const C *s, U maxChars) {
    for (U i = 0; i < maxChars && s[i]; i++) {
        out_c(s[i] < 32 ? L' ' : s[i]);
    }
}

static void out_clean_a(const char *s, U maxChars) {
    for (U i = 0; i < maxChars && s[i]; i++) {
        B c = (B)s[i];
        out_c((c >= 32 && c < 127) ? (C)c : L'?');
    }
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
    int started = 0;
    for (U i = 0; i < 10; i++) {
        C c = L'0';
        while (n >= d[i]) {
            n -= d[i];
            c++;
        }
        if (c != L'0' || started || i == 9) {
            out_c(c);
            started = 1;
        }
    }
}

static void out_hex(U v, U digits) {
    static const C hx[] = L"0123456789ABCDEF";
    out_s(L"0x");
    for (int shift = (int)(digits * 4u) - 4; shift >= 0; shift -= 4) {
        out_c(hx[(v >> (U)shift) & 15u]);
    }
}

static void out_field(const C *name, U value) {
    out_s(name);
    out_u(value);
}

static void out_section(const C *title) {
    out_nl();
    out_c(L'[');
    out_s(title);
    out_line(L"]");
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
    int started = 0;
    for (U i = 0; i < 10; i++) {
        C c = L'0';
        while (n >= d[i]) {
            n -= d[i];
            c++;
        }
        if (c != L'0' || started || i == 9) {
            msg_c(c);
            started = 1;
        }
    }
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
    static const C tmpl[] = L"DC00.TXT";
    failStage = L"Path";
    if (dirLen <= 9 || dirLen + 10 > 260 || exePath[0] != L'\\') return 123;
    if (!usb_path(exePath, dirLen)) return 123;
    for (U i = 0; i < dirLen; i++) outPath[i] = exePath[i];
    for (U i = 0; tmpl[i]; i++) outPath[dirLen + i] = tmpl[i];
    outPath[dirLen + 8] = 0;
    failStage = L"Create";
    for (U a = 0; a < 10; a++) {
        for (U b = (a ? 0u : 1u); b < 10; b++) {
            outPath[dirLen + 2] = (C)(L'0' + a);
            outPath[dirLen + 3] = (C)(L'0' + b);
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
    return 80;
}

static void probe_processes(void) {
    out_section(L"Running Processes");
    flush_now();
    if (!pLoadLibraryW || !pFreeLibrary) {
        out_line(L"LoadLibraryW unavailable");
        flush_now();
        return;
    }
    U th = pLoadLibraryW(L"toolhelp.dll");
    if (!th) {
        out_field(L"toolhelp.dll unavailable err=", GetLastError());
        out_nl();
        flush_now();
        return;
    }
    PFN_CreateToolhelp32Snapshot pSnap = (PFN_CreateToolhelp32Snapshot)GetProcAddressW(th, L"CreateToolhelp32Snapshot");
    PFN_Process32First pFirst = (PFN_Process32First)GetProcAddressW(th, L"Process32First");
    PFN_Process32Next pNext = (PFN_Process32Next)GetProcAddressW(th, L"Process32Next");
    PFN_CloseToolhelp32Snapshot pClose = (PFN_CloseToolhelp32Snapshot)GetProcAddressW(th, L"CloseToolhelp32Snapshot");
    if (!pSnap || !pFirst || !pNext || !pClose) {
        out_line(L"toolhelp exports unavailable");
        pFreeLibrary(th);
        flush_now();
        return;
    }
    U snap = pSnap(2u, 0);
    if (snap == 0xffffffffu) {
        out_field(L"CreateToolhelp32Snapshot err=", GetLastError());
        out_nl();
        pFreeLibrary(th);
        flush_now();
        return;
    }
    Proc32 pe;
    zero_mem(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    U count = 0;
    if (pFirst(snap, &pe)) {
        for (;;) {
            out_s(L"pid="); out_hex(pe.pid, 8);
            out_s(L" base="); out_hex(pe.memBase, 8);
            out_s(L" exe="); out_clean_w(pe.exe, 260);
            out_nl();
            if (++count >= 64u) {
                out_line(L"[limit]");
                break;
            }
            zero_mem(&pe, sizeof(pe));
            pe.dwSize = sizeof(pe);
            if (!pNext(snap, &pe)) break;
        }
    } else {
        out_field(L"Process32First err=", GetLastError());
        out_nl();
    }
    pClose(snap);
    pFreeLibrary(th);
    flush_now();
}

static int reg_read_str(U hKey, const C *valName, C *dst, U maxChars) {
    U type = 0, bytes = maxChars * 2u;
    if (!maxChars) return 0;
    dst[0] = 0;
    if (pRegQuery(hKey, valName, 0, &type, dst, &bytes)) {
        dst[0] = 0;
        return 0;
    }
    if ((type != 1u && type != 2u) || bytes < 2u || bytes > maxChars * 2u) {
        dst[0] = 0;
        return 0;
    }
    dst[(bytes >> 1) - 1u] = 0;
    dst[maxChars - 1u] = 0;
    return 1;
}

static int reg_read_dword(U hKey, const C *valName, U *outVal) {
    U type = 0, bytes = 4u, val = 0;
    if (pRegQuery(hKey, valName, 0, &type, &val, &bytes)) return 0;
    if (type != 4u || bytes != 4u) return 0;
    *outVal = val;
    return 1;
}

static void add_reg_dll(const C *raw) {
    if (!raw || !raw[0] || regDllCount >= 16u) return;
    static C norm[260];
    if (raw[0] == L'\\') {
        wcopy(norm, raw, 260);
    } else {
        wcopy(norm, L"\\Windows\\", 260);
        if (!wcat(norm, raw, 260)) return;
    }
    for (U i = 0; i < regDllCount; i++) {
        if (weq_ci(regDlls[i], norm)) return;
    }
    wcopy(regDlls[regDllCount++], norm, 260);
}

static void lookup_clsid_dll(const C *clsid, C *dllBuf, U bufChars) {
    static C keyPath[260];
    dllBuf[0] = 0;
    wcopy(keyPath, L"CLSID\\", 260);
    if (!wcat(keyPath, clsid, 260)) return;
    if (!wcat(keyPath, L"\\InprocServer32", 260)) return;
    U k = 0;
    if (!pRegOpen(0x80000000u, keyPath, 0, 0, &k)) {
        reg_read_str(k, L"", dllBuf, bufChars);
        pRegClose(k);
    }
}

static void enum_clsid_reg(const C *subPath, const C *tag, U maxEntries, int skipCategories) {
    U kRoot = 0;
    U rc = pRegOpen(0x80000000u, subPath, 0, 0, &kRoot);
    out_s(L"-- HKCR\\"); out_s(subPath); out_line(L" --");
    if (rc) {
        out_field(L"openErr=", rc); out_nl();
        return;
    }
    static C sub[128], nameBuf[128], dllBuf[260];
    U i;
    for (i = 0; i < maxEntries && !ioError && !truncated; i++) {
        U chars = 128u;
        sub[0] = 0;
        rc = pRegEnumK(kRoot, i, sub, &chars, 0, 0, 0, 0);
        if (rc == 259u) break;
        if (rc || chars >= 128u) {
            out_field(L"enumErr=", rc ? rc : 234u); out_nl();
            break;
        }
        sub[chars] = 0;
        if (skipCategories && weq_ci(sub, L"Categories")) {
            out_line(L"DMO-subdir: Categories");
            continue;
        }
        nameBuf[0] = 0;
        dllBuf[0] = 0;
        U kChild = 0;
        if (!pRegOpen(kRoot, sub, 0, 0, &kChild)) {
            reg_read_str(kChild, L"", nameBuf, 128);
            pRegClose(kChild);
        }
        lookup_clsid_dll(sub, dllBuf, 260);
        out_s(tag); out_s(L": "); out_clean_w(sub, 128);
        out_s(L" name="); out_clean_w(nameBuf[0] ? nameBuf : L"-", 128);
        out_s(L" dll="); out_clean_w(dllBuf[0] ? dllBuf : L"-", 260);
        out_nl();
        if (dllBuf[0]) add_reg_dll(dllBuf);
    }
    if (i == maxEntries) out_line(L"[limit]");
    pRegClose(kRoot);
}

static void probe_registry(void) {
    out_section(L"Registry: DirectShow & DMO");
    if (!pRegOpen || !pRegEnumK || !pRegQuery || !pRegClose) {
        out_line(L"Registry API unavailable");
        flush_now();
        return;
    }
    enum_clsid_reg(L"Filter", L"Filter", 96u, 0);
    enum_clsid_reg(L"DirectShow\\MediaObjects", L"DMO", 96u, 1);
    enum_clsid_reg(L"DirectShow\\MediaObjects\\Categories\\4a69b442-28be-4991-969c-b500adf5d8a8", L"DMO-VideoDec", 64u, 0);

    {
        U kExt = 0;
        U rc = pRegOpen(0x80000000u, L"Media Type\\Extensions", 0, 0, &kExt);
        out_line(L"-- HKCR\\Media Type\\Extensions --");
        if (rc) {
            out_field(L"openErr=", rc); out_nl();
        } else {
            static C extName[64], srcFilter[96];
            U i;
            for (i = 0; i < 64u && !ioError && !truncated; i++) {
                U chars = 64u;
                extName[0] = 0;
                rc = pRegEnumK(kExt, i, extName, &chars, 0, 0, 0, 0);
                if (rc == 259u) break;
                if (rc || chars >= 64u) {
                    out_field(L"enumErr=", rc ? rc : 234u); out_nl();
                    break;
                }
                extName[chars] = 0;
                srcFilter[0] = 0;
                U kChild = 0;
                if (!pRegOpen(kExt, extName, 0, 0, &kChild)) {
                    reg_read_str(kChild, L"Source Filter", srcFilter, 96);
                    pRegClose(kChild);
                }
                out_s(L"Ext: "); out_clean_w(extName, 64);
                out_s(L" sourceFilter="); out_clean_w(srcFilter[0] ? srcFilter : L"-", 96);
                out_nl();
            }
            if (i == 64u) out_line(L"[limit]");
            pRegClose(kExt);
        }
    }

    {
        static const C * const drivers[5] = {
            L"PVRKernelm1", L"PVRKernel", L"PVR3rdPartyKernel", L"VGD", L"DSP"
        };
        static C keyPath[128], dllBuf[128], prefBuf[32];
        out_line(L"-- HKLM\\Drivers\\BuiltIn (PVR/VGD/DSP) --");
        for (U i = 0; i < 5u; i++) {
            wcopy(keyPath, L"Drivers\\BuiltIn\\", 128);
            wcat(keyPath, drivers[i], 128);
            U hk = 0;
            U rc = pRegOpen(0x80000002u, keyPath, 0, 0, &hk);
            out_s(L"BuiltIn\\"); out_s(drivers[i]);
            if (rc) {
                out_field(L": err=", rc); out_nl();
                continue;
            }
            dllBuf[0] = 0;
            prefBuf[0] = 0;
            U orderVal = 0, idxVal = 0;
            int hasOrd = reg_read_dword(hk, L"Order", &orderVal);
            int hasIdx = reg_read_dword(hk, L"Index", &idxVal);
            reg_read_str(hk, L"Dll", dllBuf, 128);
            reg_read_str(hk, L"Prefix", prefBuf, 32);
            pRegClose(hk);
            out_s(L": dll="); out_clean_w(dllBuf[0] ? dllBuf : L"-", 128);
            out_s(L" prefix="); out_clean_w(prefBuf[0] ? prefBuf : L"-", 32);
            if (hasOrd) out_field(L" order=", orderVal);
            if (hasIdx) out_field(L" index=", idxVal);
            out_nl();
        }
    }

    {
        static const C * const gdiVals[3] = { L"Display", L"MainDisplay", L"DisplayType" };
        static C valBuf[128];
        U hk = 0;
        out_line(L"-- HKLM\\System\\GDI\\Drivers --");
        U rc = pRegOpen(0x80000002u, L"System\\GDI\\Drivers", 0, 0, &hk);
        if (rc) {
            out_field(L"openErr=", rc); out_nl();
        } else {
            for (U i = 0; i < 3u; i++) {
                valBuf[0] = 0;
                if (reg_read_str(hk, gdiVals[i], valBuf, 128)) {
                    out_s(gdiVals[i]); out_c(L'='); out_clean_w(valBuf, 128); out_nl();
                } else {
                    out_s(gdiVals[i]); out_line(L"=-");
                }
            }
            pRegClose(hk);
        }
    }
    flush_now();
}

static int has_media_keyword(const C *path) {
    static const char * const kw[] = {
        "media", "video", "player", "movie", "dvd", "mp4", "h264", "avc",
        "codec", "dec", "pvr", "mved", "vpu", "av", "ui", "main", "shell",
        "core", "tcpmp", "render", "mpeg", "xvid", 0
    };
    for (U i = 0; kw[i]; i++) {
        if (wcontains_ci(path, kw[i])) return 1;
    }
    return 0;
}

static void add_storage_cand(const C *path) {
    for (U i = 0; i < candCount; i++) {
        if (weq_ci(candPaths[i], path)) return;
    }
    B prio = (B)(has_media_keyword(path) ? 1u : 0u);
    if (candCount < 32u) {
        wcopy(candPaths[candCount], path, 260);
        candPrio[candCount] = prio;
        candCount++;
        return;
    }
    if (prio) {
        for (U i = 0; i < 32u; i++) {
            if (!candPrio[i]) {
                wcopy(candPaths[i], path, 260);
                candPrio[i] = 1;
                return;
            }
        }
    }
}

static void scan_storage_root(const C *root, int collectCands) {
    static Find fd;
    static C pat[260], full[260];
    U qHead = 0, qTail = 0, printed = 0;

    wcopy(pat, root, 260);
    if (!wcat(pat, L"\\*", 260)) return;
    zero_mem(&fd, sizeof(fd));
    U hRoot = FindFirstFileW(pat, &fd);
    if (hRoot == 0xffffffffu) {
        out_s(L"ROOT "); out_s(root);
        out_field(L" err=", GetLastError()); out_nl();
        return;
    }
    FindClose(hRoot);

    out_s(L"ROOT "); out_line(root);
    wcopy(dirQueue[qTail], root, 260);
    dirDepth[qTail] = 0;
    qTail++;

    while (qHead < qTail && printed < 128u && !ioError && !truncated) {
        const C *curDir = dirQueue[qHead];
        B depth = dirDepth[qHead];
        qHead++;

        wcopy(pat, curDir, 260);
        if (!wcat(pat, L"\\*", 260)) continue;
        zero_mem(&fd, sizeof(fd));
        U hf = FindFirstFileW(pat, &fd);
        if (hf == 0xffffffffu) {
            out_s(L"DIRERR "); out_clean_w(curDir, 260);
            out_field(L" err=", GetLastError()); out_nl();
            continue;
        }
        for (;;) {
            if (!weq_ci(fd.name, L".") && !weq_ci(fd.name, L"..")) {
                wcopy(full, curDir, 260);
                if (wcat(full, L"\\", 260) && wcat(full, fd.name, 260)) {
                    if (fd.attributes & 16u) {
                        out_s(L"DIR "); out_clean_w(full, 260); out_nl();
                        printed++;
                        if (depth < 3u && qTail < 32u) {
                            wcopy(dirQueue[qTail], full, 260);
                            dirDepth[qTail] = (B)(depth + 1u);
                            qTail++;
                        }
                    } else {
                        int isExeDllAx = wends_ci(fd.name, ".exe") || wends_ci(fd.name, ".dll") || wends_ci(fd.name, ".ax");
                        int isDrv = wends_ci(fd.name, ".drv");
                        if (isExeDllAx || isDrv) {
                            out_s(L"FILE "); out_clean_w(full, 260);
                            out_field(L" size=", fd.low); out_nl();
                            printed++;
                            if (collectCands && isExeDllAx) add_storage_cand(full);
                        }
                    }
                }
            }
            if (printed >= 128u || ioError || truncated) {
                if (printed >= 128u) out_line(L"[limit]");
                break;
            }
            zero_mem(&fd, sizeof(fd));
            if (!FindNextFileW(hf, &fd)) break;
        }
        FindClose(hf);
    }
}

static void probe_storage(void) {
    out_section(L"Storage Binaries");
    scan_storage_root(L"\\StaticStore", 1);
    scan_storage_root(L"\\NAND FLASH", 1);
    scan_storage_root(L"\\Program Files", 0);
    flush_now();
}

static W rd16(const B *p) {
    return (W)(((U)p[1] << 8) | p[0]);
}

static U rd32(const B *p) {
    return ((U)p[3] << 24) | ((U)p[2] << 16) | ((U)p[1] << 8) | p[0];
}

static int read_at(U fh, U fsize, U off, void *dst, U n) {
    if (off > fsize || n > fsize - off) return 0;
    if (SetFilePointer(fh, (int)off, 0, 0) == 0xffffffffu) return 0;
    U got = 0;
    if (!ReadFile(fh, dst, n, &got, 0) || got != n) return 0;
    return 1;
}

static int rva_to_off(U rva, U numSec, const B *sec, U fsize, U *offOut, U *availOut) {
    for (U i = 0; i < numSec; i++) {
        const B *s = sec + i * 40u;
        U va = rd32(s + 12u);
        U rsize = rd32(s + 16u);
        U rptr = rd32(s + 20u);
        if (rptr > fsize) continue;
        U usable = rsize <= fsize - rptr ? rsize : fsize - rptr;
        if (rva >= va && rva - va < usable) {
            U delta = rva - va;
            *offOut = rptr + delta;
            *availOut = usable - delta;
            return 1;
        }
    }
    return 0;
}

static int read_cstr_rva(U fh, U fsize, U rva, U numSec, const B *sec, char *dst, U maxLen) {
    U off = 0, avail = 0;
    dst[0] = 0;
    if (!maxLen || !rva_to_off(rva, numSec, sec, fsize, &off, &avail)) return 0;
    U toRead = avail < (maxLen - 1u) ? avail : (maxLen - 1u);
    if (!toRead || !read_at(fh, fsize, off, dst, toRead)) return 0;
    dst[toRead] = 0;
    for (U i = 0; i < toRead; i++) {
        if (!dst[i]) return 1;
    }
    return 1;
}

static int mark_seen(const C *path) {
    for (U i = 0; i < seenCount; i++) {
        if (weq_ci(seenPaths[i], path)) return 0;
    }
    if (seenCount < 64u) wcopy(seenPaths[seenCount++], path, 260);
    return 1;
}

static void inspect_pe(const C *path) {
    if (!path || !path[0] || ioError || truncated) return;
    if (!mark_seen(path)) return;
    out_s(L"\r\n-- PE: "); out_clean_w(path, 260); out_line(L" --");
    U fh = CreateFileW(path, 0x80000000u, 3u, 0, 3u, 0, 0);
    if (fh == 0xffffffffu) {
        out_field(L"openErr=", GetLastError()); out_nl();
        return;
    }
    U fsize = GetFileSize(fh, 0);
    if (fsize == 0xffffffffu || fsize >= 0x80000000u || fsize < 64u) {
        out_line(L"invalid file size");
        CloseHandle(fh);
        return;
    }
    if (!read_at(fh, fsize, 0, peHdr, 64u) || peHdr[0] != 'M' || peHdr[1] != 'Z') {
        out_line(L"not MZ");
        CloseHandle(fh);
        return;
    }
    U lfanew = rd32(peHdr + 60u);
    if (lfanew > fsize - 24u) {
        out_line(L"bad e_lfanew");
        CloseHandle(fh);
        return;
    }
    B fhdr[24];
    if (!read_at(fh, fsize, lfanew, fhdr, 24u) ||
        fhdr[0] != 'P' || fhdr[1] != 'E' || fhdr[2] != 0 || fhdr[3] != 0) {
        out_line(L"not PE");
        CloseHandle(fh);
        return;
    }
    U machine = rd16(fhdr + 4u);
    U numSec = rd16(fhdr + 6u);
    U optSize = rd16(fhdr + 20u);
    if (optSize < 96u || optSize > 512u || numSec > 64u) {
        out_line(L"unsupported header");
        CloseHandle(fh);
        return;
    }
    U optOff = lfanew + 24u;
    if (optOff > fsize || optSize > fsize - optOff) {
        out_line(L"truncated optional header");
        CloseHandle(fh);
        return;
    }
    if (!read_at(fh, fsize, optOff, optBuf, optSize) || rd16(optBuf) != 0x10bu) {
        out_line(L"not PE32");
        CloseHandle(fh);
        return;
    }
    U secOff = optOff + optSize;
    U secBytes = numSec * 40u;
    if (secOff > fsize || secBytes > fsize - secOff) {
        out_line(L"truncated sections");
        CloseHandle(fh);
        return;
    }
    if (secBytes && !read_at(fh, fsize, secOff, secBuf, secBytes)) {
        out_line(L"section read error");
        CloseHandle(fh);
        return;
    }
    out_field(L"size=", fsize);
    out_s(L" machine="); out_hex(machine, 4);
    out_field(L" sections=", numSec);
    out_nl();

    U numDirs = rd32(optBuf + 92u);

    if (numDirs >= 1u && optSize >= 104u) {
        U expRva = rd32(optBuf + 96u);
        U expSize = rd32(optBuf + 100u);
        U expOff = 0, expAvail = 0;
        if (expRva && expSize) {
            if (rva_to_off(expRva, numSec, secBuf, fsize, &expOff, &expAvail) && expAvail >= 40u) {
                B ed[40];
                if (read_at(fh, fsize, expOff, ed, 40u)) {
                    U base = rd32(ed + 16u);
                    U nFuncs = rd32(ed + 20u);
                    U nNames = rd32(ed + 24u);
                    U namesRva = rd32(ed + 32u);
                    out_field(L"exports: funcs=", nFuncs);
                    out_field(L" names=", nNames);
                    out_field(L" base=", base);
                    out_nl();
                    if (nNames && namesRva) {
                        U nOff = 0, nAvail = 0;
                        if (rva_to_off(namesRva, numSec, secBuf, fsize, &nOff, &nAvail)) {
                            U maxByAvail = nAvail >> 2;
                            U limit = nNames < 128u ? nNames : 128u;
                            if (maxByAvail < limit) limit = maxByAvail;
                            if (limit && read_at(fh, fsize, nOff, peWork, limit * 4u)) {
                                char sym[96];
                                for (U i = 0; i < limit && !ioError && !truncated; i++) {
                                    U srva = rd32(peWork + i * 4u);
                                    if (read_cstr_rva(fh, fsize, srva, numSec, secBuf, sym, sizeof(sym))) {
                                        out_s(L"exp: "); out_clean_a(sym, sizeof(sym)); out_nl();
                                    } else {
                                        out_line(L"exp: <invalid>");
                                    }
                                }
                                if (nNames > limit) out_line(L"exp: [limit]");
                            }
                        } else {
                            out_line(L"exports: bad names RVA");
                        }
                    }
                }
            } else {
                out_line(L"exports: bad RVA");
            }
        }
    }

    if (numDirs >= 2u && optSize >= 112u) {
        U impRva = rd32(optBuf + 104u);
        U impSize = rd32(optBuf + 108u);
        U impOff = 0, impAvail = 0;
        if (impRva && impSize) {
            if (rva_to_off(impRva, numSec, secBuf, fsize, &impOff, &impAvail)) {
                static B impDescs[640];
                U maxDesc = 32u;
                U availDesc = impAvail >= 20u ? (impAvail < 640u ? impAvail : 640u) : 0u;
                if (availDesc) {
                    U count = 0;
                    while ((count + 1u) * 20u <= availDesc && count < maxDesc) count++;
                    if (count && read_at(fh, fsize, impOff, impDescs, count * 20u)) {
                        for (U i = 0; i < count && !ioError && !truncated; i++) {
                            const B *d = impDescs + i * 20u;
                            U oft = rd32(d + 0u);
                            U tds = rd32(d + 4u);
                            U fwc = rd32(d + 8u);
                            U nrva = rd32(d + 12u);
                            U ft = rd32(d + 16u);
                            if (!oft && !tds && !fwc && !nrva && !ft) break;
                            char dllName[64];
                            if (!read_cstr_rva(fh, fsize, nrva, numSec, secBuf, dllName, sizeof(dllName))) {
                                out_line(L"impDLL: <invalid>");
                                continue;
                            }
                            if (aeq_ci(dllName, "COREDLL.dll")) {
                                out_s(L"impDLL: "); out_clean_a(dllName, sizeof(dllName)); out_line(L" (skipped)");
                                continue;
                            }
                            out_s(L"impDLL: "); out_clean_a(dllName, sizeof(dllName)); out_nl();
                            U thunkRva = oft ? oft : ft;
                            if (!thunkRva) continue;
                            U tOff = 0, tAvail = 0;
                            if (!rva_to_off(thunkRva, numSec, secBuf, fsize, &tOff, &tAvail)) {
                                out_line(L"imp: <bad thunk RVA>");
                                continue;
                            }
                            U tCount = tAvail >> 2;
                            if (tCount > 48u) tCount = 48u;
                            if (tCount && read_at(fh, fsize, tOff, peWork, tCount * 4u)) {
                                char sym[96];
                                for (U k = 0; k < tCount && !ioError && !truncated; k++) {
                                    U val = rd32(peWork + k * 4u);
                                    if (!val) break;
                                    if (val & 0x80000000u) {
                                        out_field(L"imp: #", val & 0xffffu); out_nl();
                                    } else if (val <= 0x7ffffffdu &&
                                               read_cstr_rva(fh, fsize, val + 2u, numSec, secBuf, sym, sizeof(sym))) {
                                        out_s(L"imp: "); out_clean_a(sym, sizeof(sym)); out_nl();
                                    } else {
                                        out_line(L"imp: <invalid>");
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                out_line(L"imports: bad RVA");
            }
        }
    }

    CloseHandle(fh);
    flush_now();
}

static void probe_pe_sections(void) {
    static const C * const winDlls[12] = {
        L"\\Windows\\pvr_mved1.dll",
        L"\\Windows\\VideoProcessNew.dll",
        L"\\Windows\\SPGOD_CE_DLL.dll",
        L"\\Windows\\pvr_kernelm1.dll",
        L"\\Windows\\pvr_kernel.dll",
        L"\\Windows\\um3partyif.dll",
        L"\\Windows\\vgd.dll",
        L"\\Windows\\dsp.dll",
        L"\\Windows\\ddraw.dll",
        L"\\Windows\\ddi_powervr.dll",
        L"\\Windows\\wmvdmod.dll",
        L"\\Windows\\flashviddec_on2_wince.dll"
    };

    out_section(L"PE Inspection: \\Windows Video/GPU/PVR DLLs");
    for (U i = 0; i < 12u && !ioError && !truncated; i++) {
        inspect_pe(winDlls[i]);
    }
    flush_now();

    out_section(L"PE Inspection: Registered Filter/DMO DLLs");
    if (!regDllCount) out_line(L"(none)");
    for (U i = 0; i < regDllCount && !ioError && !truncated; i++) {
        inspect_pe(regDlls[i]);
    }
    flush_now();

    out_section(L"PE Inspection: Storage Binaries");
    if (!candCount) out_line(L"(none)");
    for (U i = 0; i < candCount && !ioError && !truncated; i++) {
        inspect_pe(candPaths[i]);
    }
    flush_now();
}

static void probe_std_load(const C *dll, const C *exp1, const C *exp2) {
    out_s(L"lib "); out_s(dll); out_s(L": ");
    flush_now();
    if (!pLoadLibraryW || !pFreeLibrary) {
        out_line(L"LoadLibraryW unavailable");
        flush_now();
        return;
    }
    U h = pLoadLibraryW(dll);
    if (!h) {
        out_field(L"loadErr=", GetLastError()); out_nl();
        flush_now();
        return;
    }
    out_s(L"load=OK");
    if (exp1) {
        out_s(L" "); out_s(exp1); out_c(L'=');
        out_c(GetProcAddressW(h, exp1) ? L'1' : L'0');
    }
    if (exp2) {
        out_s(L" "); out_s(exp2); out_c(L'=');
        out_c(GetProcAddressW(h, exp2) ? L'1' : L'0');
    }
    out_nl();
    pFreeLibrary(h);
    flush_now();
}

static void probe_oem_load(const C *path) {
    static const C * const oemExps[7] = {
        L"DllGetClassObject", L"OMX_Init", L"OMX_GetHandle",
        L"CreateVideoProcess", L"VideoProcessInit", L"MVED_Init", L"VDEC_Init"
    };
    out_s(L"oem "); out_s(path); out_s(L": ");
    flush_now();
    if (pLoadLibraryExW && pFreeLibrary) {
        U hd = pLoadLibraryExW(path, 0, 2u);
        if (hd) {
            out_s(L"datafile=OK ");
            pFreeLibrary(hd);
        } else {
            out_field(L"datafileErr=", GetLastError());
            out_c(L' ');
        }
    } else {
        out_s(L"datafile=unavailable ");
    }
    flush_now();
    if (!pLoadLibraryW || !pFreeLibrary) {
        out_line(L"load=unavailable");
        flush_now();
        return;
    }
    U h = pLoadLibraryW(path);
    if (!h) {
        out_field(L"loadErr=", GetLastError()); out_nl();
        flush_now();
        return;
    }
    out_s(L"load=OK");
    for (U i = 0; i < 7u; i++) {
        if (GetProcAddressW(h, oemExps[i])) {
            out_c(L' '); out_s(oemExps[i]); out_s(L"=1");
        }
    }
    out_nl();
    pFreeLibrary(h);
    flush_now();
}

static void probe_loadlibrary(void) {
    out_section(L"LoadLibrary Probe");
    probe_std_load(L"ddraw.dll", L"DirectDrawCreate", L"DirectDrawCreateEx");
    probe_std_load(L"quartz.dll", L"DllGetClassObject", 0);
    probe_std_load(L"msdmo.dll", L"DMOEnum", L"MoInitMediaType");
    probe_std_load(L"libEGL.dll", L"eglInitialize", 0);
    probe_std_load(L"libGLES_CM.dll", L"glGetString", 0);
    probe_std_load(L"imaging.dll", L"DllGetClassObject", 0);

    probe_oem_load(L"\\Windows\\pvr_mved1.dll");
    probe_oem_load(L"\\Windows\\VideoProcessNew.dll");
    probe_oem_load(L"\\Windows\\SPGOD_CE_DLL.dll");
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
            pLoadLibraryW = (PFN_LoadLibraryW)GetProcAddressW(core, L"LoadLibraryW");
            pLoadLibraryExW = (PFN_LoadLibraryExW)GetProcAddressW(core, L"LoadLibraryExW");
            pFreeLibrary = (PFN_FreeLibrary)GetProcAddressW(core, L"FreeLibrary");
            pRegOpen = (PFN_RegOpenKeyExW)GetProcAddressW(core, L"RegOpenKeyExW");
            pRegEnumK = (PFN_RegEnumKeyExW)GetProcAddressW(core, L"RegEnumKeyExW");
            pRegQuery = (PFN_RegQueryValueExW)GetProcAddressW(core, L"RegQueryValueExW");
            pRegClose = (PFN_RegCloseKey)GetProcAddressW(core, L"RegCloseKey");
        }

        out_c(0xfeff);
        out_line(L"CEProbe 3.5 ARM / H.264 & video decoder discovery (read-only)");
        if (ver.size) {
            out_field(L"OS ", ver.major); out_field(L".", ver.minor);
            out_field(L" build ", ver.build); out_nl();
        } else {
            out_line(L"OS unknown");
        }
        out_field(L"Display ", (U)GetSystemMetrics(0));
        out_field(L" x ", (U)GetSystemMetrics(1)); out_nl();
        out_field(L"RAM MiB free/total ", mem.freeRam >> 20);
        out_field(L"/", mem.ram >> 20); out_nl();
        if (ver.size) { out_field(L"Platform ID: ", ver.platform); out_nl(); }
        out_field(L"CPU architecture: ", sys.arch); out_nl();
        out_field(L"Processor type: ", sys.type); out_nl();
        out_field(L"Level: ", sys.level); out_field(L" revision: ", sys.revision); out_nl();
        out_field(L"Processor count: ", sys.cores); out_nl();
        out_field(L"Page bytes: ", sys.page); out_nl();
        out_field(L"Physical bytes: ", mem.ram); out_nl();
        out_field(L"Available physical bytes: ", mem.freeRam); out_nl();
        out_field(L"Available virtual bytes: ", mem.freeVirt); out_nl();
        out_s(L"EXE: "); out_s(exePath); out_nl();
        flush_now();

        if (!ioError && !truncated) probe_processes();
        if (!ioError && !truncated) probe_registry();
        if (!ioError && !truncated) probe_storage();
        if (!ioError && !truncated) probe_pe_sections();
        if (!ioError && !truncated) probe_loadlibrary();

        if (!ioError && !truncated) out_line(L"\r\n[END]");
        flush_now();
        err = ioError;
        if (!CloseHandle(outHandle) && !err) {
            failStage = L"Close";
            err = 1u;
        }
    }

    msg_summary();
    if (err) {
        msg_s(L"\r\n"); msg_s(failStage ? failStage : L"Error");
        msg_s(L" error "); msg_u(err);
    } else {
        msg_s(L"\r\nSaved: "); msg_s(outPath + dirLen);
        if (truncated) msg_s(L" (partial)");
    }
    msgBuf[msgLen] = 0;
    MessageBoxW(0, msgBuf, CAP, 0x40000u);
    return 0;
}
