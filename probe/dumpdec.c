// CEProbe 3.6: Read-only extractor for RoadRover I9 video decoder & renderer DLLs.
// Copies 9 fixed binaries from \StaticStore\I9\ to \USB Disk\CEProbe\DEC_BIN\
// with a CRC-32 manifest DM01.TXT..DM99.TXT. Never modifies car files or registry.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C) == 2 && sizeof(void *) == 4, "requires 32-bit target and UTF-16");

#include "usb.h"

#define CAP L"CEProbe 3.6  |  DumpDec"
#define OUT_BUF_CAP 4096u
#define CHUNK_SIZE 16384u
#define MAX_DLL_SIZE 1048576u

typedef struct { U size, major, minor, build, platform; C csd[128]; } Version;
typedef struct {
    W arch, reserved;
    U page, low, high, mask, cores, type, granularity;
    W level, revision;
} Sys;
typedef struct { U size, load, ram, freeRam, page, freePage, virt, freeVirt; } Mem;

_Static_assert(sizeof(Version) == 276 && sizeof(Sys) == 36 && sizeof(Mem) == 32, "CE ABI");

extern U CloseHandle(U);
extern U CreateDirectoryW(const C *, void *);
extern U CreateFileW(const C *, U, U, void *, U, U, void *);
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
extern U WriteFile(U, const void *, U, U *, void *);

typedef U (*PFN_FlushFileBuffers)(U);
static PFN_FlushFileBuffers pFlushFileBuffers;

static C exePath[260];
static C manifestPath[260];
static C binDir[260];
static C dstPath[260];
static C outBuf[OUT_BUF_CAP];
static U outLen, outHandle, ioError;
static C msgBuf[1024];
static U msgLen;
static const C *failStage;

static Version ver;
static Sys sys;
static Mem mem;

static U crcTab[256];
static B chunkBuf[CHUNK_SIZE];

static void wcopy(C *dst, const C *src, U maxChars) {
    if (!maxChars) return;
    U i = 0;
    while (i + 1u < maxChars && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static int wcat(C *dst, const C *src, U maxChars) {
    U n = 0;
    while (dst[n]) n++;
    U i = 0;
    while (src[i]) {
        if (n + 1u >= maxChars) {
            dst[n] = 0;
            return 0;
        }
        dst[n++] = src[i++];
    }
    dst[n] = 0;
    return 1;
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
    int started = 0;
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

static void out_hex(U v) {
    static const C hx[] = L"0123456789ABCDEF";
    out_s(L"0x");
    for (int shift = 28; shift >= 0; shift -= 4) {
        out_c(hx[(v >> (U)shift) & 15u]);
    }
}

static void out_field(const C *name, U value) {
    out_s(name);
    out_u(value);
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

static void init_crc32(void) {
    for (U i = 0; i < 256u; i++) {
        U c = i;
        for (U k = 0; k < 8u; k++) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        crcTab[i] = c;
    }
}

static U create_manifest_file(U dirLen) {
    static const C tmpl[] = L"DM00.TXT";
    failStage = L"Path";
    if (dirLen <= 9u || dirLen + 32u > 260u || exePath[0] != L'\\') return 123u;
    if (!usb_path(exePath, dirLen)) return 123u;
    for (U i = 0; i < dirLen; i++) manifestPath[i] = exePath[i];
    for (U i = 0; tmpl[i]; i++) manifestPath[dirLen + i] = tmpl[i];
    manifestPath[dirLen + 8u] = 0;

    failStage = L"Create";
    for (U a = 0; a < 10u; a++) {
        for (U b = (a ? 0u : 1u); b < 10u; b++) {
            manifestPath[dirLen + 2u] = (C)(L'0' + a);
            manifestPath[dirLen + 3u] = (C)(L'0' + b);
            U h = CreateFileW(manifestPath, 0x40000000u, 0, 0, 1u, 0x80u, 0);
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

int entry(void) {
    static const C * const srcPaths[9] = {
        L"\\StaticStore\\I9\\Filters\\h264decdll.dll",
        L"\\StaticStore\\I9\\Filters\\voH264Dec.dll",
        L"\\StaticStore\\I9\\Filters\\voVidDec.Dll",
        L"\\StaticStore\\I9\\Filters\\voFltVR.Dll",
        L"\\StaticStore\\I9\\Filters\\voPV.dll",
        L"\\StaticStore\\I9\\Filters\\voCCRRR.Dll",
        L"\\StaticStore\\I9\\Filters\\voMP4FR.dll",
        L"\\StaticStore\\I9\\BHVidRenderer.dll",
        L"\\StaticStore\\I9\\BHSurfMgr.dll"
    };
    static const C * const dstNames[9] = {
        L"h264decdll.dll",
        L"voH264Dec.dll",
        L"voVidDec.dll",
        L"voFltVR.dll",
        L"voPV.dll",
        L"voCCRRR.dll",
        L"voMP4FR.dll",
        L"BHVidRenderer.dll",
        L"BHSurfMgr.dll"
    };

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

    U copied = 0, skipped = 0, failed = 0, totalBytes = 0;
    U err = create_manifest_file(dirLen);
    if (!err) {
        U core = GetModuleHandleW(L"coredll.dll");
        if (core) pFlushFileBuffers = (PFN_FlushFileBuffers)GetProcAddressW(core, L"FlushFileBuffers");

        out_c(0xfeff);
        out_line(L"CEProbe 3.6 ARM / Read-only RoadRover I9 decoder DLL extractor");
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
        out_s(L"EXE: "); out_line(exePath);

        for (U i = 0; i < dirLen; i++) binDir[i] = exePath[i];
        binDir[dirLen] = 0;
        wcat(binDir, L"DEC_BIN", 260u);
        out_s(L"DIR: "); out_line(binDir);

        U dirOk = CreateDirectoryW(binDir, 0);
        U dirErr = dirOk ? 0u : GetLastError();
        if (!dirOk && dirErr != 183u) {
            U code = dirErr ? dirErr : 1u;
            out_field(L"mkdirErr=", code); out_nl();
            flush_now();
            err = ioError ? ioError : code;
            if (!ioError) failStage = L"Dir";
        } else {
            init_crc32();
            for (U i = 0; i < 9u && !ioError; i++) {
                const C *src = srcPaths[i];
                const C *dstName = dstNames[i];
                U hIn = CreateFileW(src, 0x80000000u, 3u, 0, 3u, 0, 0);
                if (hIn == 0xffffffffu) {
                    U e = GetLastError();
                    out_s(L"file="); out_s(dstName);
                    out_s(L" src="); out_s(src);
                    out_field(L" status=openErr err=", e); out_nl();
                    failed++;
                    flush_now();
                    continue;
                }
                U fsize = GetFileSize(hIn, 0);
                if (fsize == 0xffffffffu || fsize == 0u || fsize > MAX_DLL_SIZE) {
                    out_s(L"file="); out_s(dstName);
                    out_s(L" src="); out_s(src);
                    out_field(L" status=sizeErr size=", fsize); out_nl();
                    CloseHandle(hIn);
                    failed++;
                    flush_now();
                    continue;
                }

                wcopy(dstPath, binDir, 260u);
                wcat(dstPath, L"\\", 260u);
                wcat(dstPath, dstName, 260u);

                U hOut = CreateFileW(dstPath, 0x40000000u, 0, 0, 1u, 0x80u, 0);
                if (hOut == 0xffffffffu) {
                    U e = GetLastError();
                    CloseHandle(hIn);
                    out_s(L"file="); out_s(dstName);
                    out_s(L" src="); out_s(src);
                    if (e == 80u || e == 183u) {
                        out_field(L" status=exists err=", e); out_nl();
                        skipped++;
                    } else {
                        out_field(L" status=createErr err=", e); out_nl();
                        failed++;
                    }
                    flush_now();
                    continue;
                }

                U rem = fsize, copiedBytes = 0, crc = 0xffffffffu, copyErr = 0, errCode = 0;
                const C *errStatus = 0;
                while (rem > 0u) {
                    U want = rem < CHUNK_SIZE ? rem : CHUNK_SIZE;
                    U got = 0;
                    if (!ReadFile(hIn, chunkBuf, want, &got, 0) || got != want) {
                        errCode = GetLastError();
                        errStatus = L"readErr";
                        copyErr = 1u;
                        break;
                    }
                    U written = 0;
                    if (!WriteFile(hOut, chunkBuf, got, &written, 0) || written != got) {
                        errCode = GetLastError();
                        errStatus = L"writeErr";
                        copyErr = 1u;
                        break;
                    }
                    for (U b = 0; b < got; b++) {
                        crc = crcTab[(crc ^ chunkBuf[b]) & 0xffu] ^ (crc >> 8);
                    }
                    rem -= got;
                    copiedBytes += got;
                }

                if (!copyErr && copiedBytes == fsize) {
                    if (pFlushFileBuffers) pFlushFileBuffers(hOut);
                    CloseHandle(hOut);
                    CloseHandle(hIn);
                    crc = ~crc;
                    copied++;
                    totalBytes += fsize;
                    out_s(L"file="); out_s(dstName);
                    out_s(L" src="); out_s(src);
                    out_field(L" status=ok bytes=", fsize);
                    out_s(L" crc32="); out_hex(crc); out_nl();
                } else {
                    CloseHandle(hOut);
                    CloseHandle(hIn);
                    out_s(L"file="); out_s(dstName);
                    out_s(L" src="); out_s(src);
                    out_s(L" status="); out_s(errStatus ? errStatus : L"copyErr");
                    out_field(L" err=", errCode); out_nl();
                    failed++;
                }
                flush_now();
            }

            if (!ioError) {
                out_field(L"copied=", copied);
                out_field(L" skipped=", skipped);
                out_field(L" failed=", failed);
                out_field(L" totalBytes=", totalBytes);
                out_nl();
                out_line(L"[END]");
                flush_now();
            }
            err = ioError;
        }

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
        msg_s(L"\r\nCopied: "); msg_u(copied); msg_s(L"/9 (skip ");
        msg_u(skipped); msg_s(L", fail "); msg_u(failed); msg_c(L')');
        msg_s(L"\r\nSaved: "); msg_s(manifestPath + dirLen);
    }
    msgBuf[msgLen] = 0;
    MessageBoxW(0, msgBuf, CAP, 0x40000u);
    return 0;
}
