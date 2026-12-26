// CEProbe 6.31: Read-only WinCE ARM inspector for \Windows\UsbCdcDriver.dll
// and USB/Comm NCM/CDC registry entries. Writes only \USB Disk\CEProbe\QI01.TXT..QI99.TXT.
// Never modifies car files or registry; never copies OEM DLLs; no phone required.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
_Static_assert(sizeof(C) == 2 && sizeof(void *) == 4, "requires 32-bit target and UTF-16");

#include "usb.h"

#define CAP L"CEProbe 6.31  |  UsbCdcDriver"
#define HEADER_LINE L"CEProbe 6.31 / WinCE UsbCdcDriver & USB Registry Check"
#define MAX_CHARS 131072u
#define OUT_BUF_CAP 4096u
#define SCAN_CHUNK 8192u
#define SCAN_OVERLAP 32u

typedef struct { U size, major, minor, build, platform; C csd[128]; } Version;
typedef struct {
    W arch, reserved;
    U page, low, high, mask, cores, type, granularity;
    W level, revision;
} Sys;
typedef struct { U size, load, ram, freeRam, page, freePage, virt, freeVirt; } Mem;
_Static_assert(sizeof(Version) == 276 && sizeof(Sys) == 36 && sizeof(Mem) == 32, "CE ABI");

extern U CloseHandle(U);
extern U CreateFileW(const C *, U, U, void *, U, U, void *);
extern U GetFileAttributesW(const C *);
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
typedef U (*PFN_LoadLibraryExW)(const C *, U, U);
typedef U (*PFN_FreeLibrary)(U);
typedef U (*PFN_RegOpenKeyExW)(U, const C *, U, U, U *);
typedef U (*PFN_RegEnumKeyExW)(U, U, C *, U *, U *, C *, U *, void *);
typedef U (*PFN_RegEnumValueW)(U, U, C *, U *, U *, U *, B *, U *);
typedef U (*PFN_RegQueryValueExW)(U, const C *, U *, U *, void *, U *);
typedef U (*PFN_RegCloseKey)(U);

static PFN_FlushFileBuffers pFlushFileBuffers;
static PFN_LoadLibraryExW pLoadLibraryExW;
static PFN_FreeLibrary pFreeLibrary;
static PFN_RegOpenKeyExW pRegOpen;
static PFN_RegEnumKeyExW pRegEnumK;
static PFN_RegEnumValueW pRegEnumV;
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

static B peHdr[64];
static B optBuf[512];
static B secBuf[2560];
static B peWork[2048];
static B scanBuf[SCAN_OVERLAP + SCAN_CHUNK];
static B valData[512] __attribute__((aligned(4)));
static C valName[128];

typedef struct {
    U peOk;
    U importNdis;
    U importUsbd;
    U expUsbAttach;
    U expDriverEntry;
    U expCom;
    U expCdc;
    U kwNdis;
    U kwNcm;
    U kwSerial;
    U modProbeMode; // 0=none, 1=already-loaded, 2=datafile, 3=loadlibrary
} DllSummary;

static DllSummary cdcSum, serSum;
static U filePresent[8];
static U regKeyBudget;

static void zero_mem(void *dst, U n) {
    volatile B *p = (volatile B *)dst;
    for (U i = 0; i < n; i++) p[i] = 0;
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

static int astarts_ci(const char *s, const char *prefix) {
    while (*prefix) {
        if (!*s || upper_a(*s++) != upper_a(*prefix++)) return 0;
    }
    return 1;
}

static int wcontains_ci(const C *hay, const char *needle) {
    for (U i = 0; hay[i]; i++) {
        U j = 0;
        while (needle[j]) {
            C hc = hay[i + j];
            if (!hc || hc >= 128u) break;
            if (upper(hc) != upper((C)(B)needle[j])) break;
            j++;
        }
        if (!needle[j]) return 1;
    }
    return 0;
}

static U rd16(const B *p) {
    return (U)p[0] | ((U)p[1] << 8);
}

static U rd32(const B *p) {
    return (U)p[0] | ((U)p[1] << 8) | ((U)p[2] << 16) | ((U)p[3] << 24);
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

static void raw_put(C c) {
    if (ioError) return;
    if (outLen >= OUT_BUF_CAP) flush_now();
    if (!ioError && outLen < OUT_BUF_CAP) outBuf[outLen++] = c;
}

static void out_c(C c) {
    if (ioError || truncated) return;
    if (totalChars >= MAX_CHARS - 24u) {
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

static void out_nl(void) {
    out_s(L"\r\n");
}

static void out_line(const C *s) {
    out_s(s);
    out_nl();
}

static void out_clean_w(const C *s, U maxChars) {
    for (U i = 0; i < maxChars && s[i]; i++) {
        out_c(s[i] < 32u ? L' ' : s[i]);
    }
}

static void out_clean_a(const char *s, U maxChars) {
    for (U i = 0; i < maxChars && s[i]; i++) {
        B c = (B)s[i];
        out_c((c >= 32u && c < 127u) ? (C)c : L'?');
    }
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

static U create_report_file(U dirLen) {
    static const C tmpl[] = L"QI00.TXT";
    failStage = L"Path";
    if (dirLen <= 9u || dirLen + 10u > 260u || exePath[0] != L'\\') return 123u;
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

static void check_files(void) {
    static const C * const paths[8] = {
        L"\\Windows\\UsbCdcDriver.dll",
        L"\\Windows\\UsbSerialDriver.dll",
        L"\\Windows\\usbcdcncm.dll",
        L"\\Windows\\rndisfn.dll",
        L"\\Windows\\rndismp.dll",
        L"\\Windows\\usbrndis.dll",
        L"\\Windows\\ndis.dll",
        L"\\Windows\\tcpip6.dll"
    };
    out_section(L"System Files");
    for (U i = 0; i < 8u; i++) {
        U attr = GetFileAttributesW(paths[i]);
        out_s(L"file "); out_s(paths[i]);
        if (attr == 0xffffffffu) {
            filePresent[i] = 0;
            out_field(L" present=0 err=", GetLastError());
            out_nl();
        } else {
            filePresent[i] = 1;
            out_s(L" present=1 attr="); out_hex(attr, 8);
            out_nl();
        }
    }
    flush_now();
}

static void dump_reg_value(const C *name, U type, const B *data, U bytes) {
    out_s(L"  val ");
    out_clean_w(name[0] ? name : L"(default)", 128);
    if (type == 4u && bytes == 4u) {
        U v = rd32(data);
        out_s(L" DWORD="); out_u(v); out_s(L" ("); out_hex(v, 8); out_line(L")");
    } else if (type == 1u || type == 2u) {
        out_s(L" SZ=");
        U chars = bytes >> 1;
        if (chars > 255u) chars = 255u;
        const C *ws = (const C *)data;
        for (U i = 0; i < chars && ws[i]; i++) out_c(ws[i] < 32u ? L' ' : ws[i]);
        out_nl();
    } else if (type == 7u) {
        out_s(L" MULTI_SZ=");
        U chars = bytes >> 1;
        if (chars > 255u) chars = 255u;
        const C *ws = (const C *)data;
        int sep = 0;
        for (U i = 0; i < chars; i++) {
            if (!ws[i]) {
                if (i + 1u < chars && ws[i + 1u]) {
                    out_c(L'|');
                    sep = 0;
                } else {
                    break;
                }
            } else {
                out_c(ws[i] < 32u ? L' ' : ws[i]);
                sep = 1;
            }
        }
        (void)sep;
        out_nl();
    } else {
        out_field(L" type=", type);
        out_field(L" bytes=", bytes);
        out_nl();
    }
}

static void dump_key_values(U hk) {
    if (pRegEnumV) {
        for (U i = 0; i < 32u && !ioError && !truncated; i++) {
            U nc = 127u, type = 0, db = sizeof(valData) - 2u;
            valName[0] = 0;
            zero_mem(valData, sizeof(valData));
            U rc = pRegEnumV(hk, i, valName, &nc, 0, &type, valData, &db);
            if (rc == 259u) break;
            if (rc) {
                out_field(L"  enumValErr=", rc); out_nl();
                break;
            }
            if (nc < 128u) valName[nc] = 0; else valName[127] = 0;
            if (db > sizeof(valData) - 2u) db = sizeof(valData) - 2u;
            dump_reg_value(valName, type, valData, db);
        }
        return;
    }
    static const C * const fallbackVals[] = {
        L"DLL", L"Dll", L"Prefix", L"FriendlyName", L"Order", L"Index",
        L"IClass", L"bConfigurationValue", L"ImagePath", L"Group", L"Route", L"Enabled", 0
    };
    for (U i = 0; fallbackVals[i] && !ioError && !truncated; i++) {
        U type = 0, db = sizeof(valData) - 2u;
        zero_mem(valData, sizeof(valData));
        if (!pRegQuery(hk, fallbackVals[i], 0, &type, valData, &db)) {
            if (db > sizeof(valData) - 2u) db = sizeof(valData) - 2u;
            dump_reg_value(fallbackVals[i], type, valData, db);
        }
    }
}

static void dump_reg_tree(U root, const C *path, U maxDepth, U depth) {
    if (ioError || truncated || !regKeyBudget) return;
    regKeyBudget--;
    U hk = 0;
    U rc = pRegOpen(root, path, 0, 0, &hk);
    out_s(L"KEY HKLM\\"); out_clean_w(path, 256);
    if (rc) {
        out_field(L" openErr=", rc); out_nl();
        return;
    }
    out_nl();
    dump_key_values(hk);
    if (depth < maxDepth && pRegEnumK) {
        C sub[96];
        C child[260];
        for (U i = 0; i < 48u && !ioError && !truncated && regKeyBudget; i++) {
            U chars = 95u;
            sub[0] = 0;
            rc = pRegEnumK(hk, i, sub, &chars, 0, 0, 0, 0);
            if (rc == 259u) break;
            if (rc || chars >= 95u) {
                out_field(L"  enumKeyErr=", rc ? rc : 234u); out_nl();
                break;
            }
            sub[chars] = 0;
            U pos = 0;
            while (pos < 258u && path[pos]) { child[pos] = path[pos]; pos++; }
            if (pos + 2u + chars >= 260u) continue;
            child[pos++] = L'\\';
            for (U j = 0; j < chars; j++) child[pos++] = sub[j];
            child[pos] = 0;
            dump_reg_tree(root, child, maxDepth, depth + 1u);
        }
    }
    pRegClose(hk);
}

static int is_net_comm_key(const C *name) {
    static const char * const kw[] = {
        "cdc", "ncm", "usb", "rndis", "eth", "net", "async", "tcpip6", "ndis", "ecm", "acm", 0
    };
    for (U i = 0; kw[i]; i++) {
        if (wcontains_ci(name, kw[i])) return 1;
    }
    return 0;
}

static void probe_registry(void) {
    out_section(L"Registry: USB ClientDrivers & LoadClients");
    if (!pRegOpen || !pRegEnumK || !pRegQuery || !pRegClose) {
        out_line(L"Registry API unavailable");
        flush_now();
        return;
    }
    regKeyBudget = 160u;
    dump_reg_tree(0x80000002u, L"Drivers\\USB\\ClientDrivers\\CDC", 3u, 0u);
    dump_reg_tree(0x80000002u, L"Drivers\\USB\\ClientDrivers\\TCDC", 3u, 0u);
    dump_reg_tree(0x80000002u, L"Drivers\\USB\\ClientDrivers", 1u, 0u);
    regKeyBudget = 180u;
    dump_reg_tree(0x80000002u, L"Drivers\\USB\\LoadClients", 4u, 0u);
    flush_now();

    out_section(L"Registry: Comm NDIS/CDC/USB");
    U hComm = 0;
    U rc = pRegOpen(0x80000002u, L"Comm", 0, 0, &hComm);
    if (rc) {
        out_field(L"HKLM\\Comm openErr=", rc); out_nl();
        flush_now();
        return;
    }
    C sub[96];
    C child[260];
    regKeyBudget = 120u;
    for (U i = 0; i < 96u && !ioError && !truncated; i++) {
        U chars = 95u;
        sub[0] = 0;
        rc = pRegEnumK(hComm, i, sub, &chars, 0, 0, 0, 0);
        if (rc == 259u) break;
        if (rc || chars >= 95u) {
            out_field(L"Comm enumErr=", rc ? rc : 234u); out_nl();
            break;
        }
        sub[chars] = 0;
        out_s(L"Comm\\"); out_clean_w(sub, 96); out_nl();
        if (is_net_comm_key(sub) && regKeyBudget) {
            U pos = 0;
            static const C pfx[] = L"Comm\\";
            while (pfx[pos]) { child[pos] = pfx[pos]; pos++; }
            for (U j = 0; j < chars && pos < 258u; j++) child[pos++] = sub[j];
            child[pos] = 0;
            dump_reg_tree(0x80000002u, child, 2u, 0u);
        }
    }
    pRegClose(hComm);
    flush_now();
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
    return 1;
}

static void classify_export(const char *sym, DllSummary *sum) {
    if (aeq_ci(sym, "USBDeviceAttach")) sum->expUsbAttach = 1;
    if (aeq_ci(sym, "DriverEntry") || aeq_ci(sym, "NCM_Init") || aeq_ci(sym, "ETH_Init"))
        sum->expDriverEntry = 1;
    if (astarts_ci(sym, "COM_") || astarts_ci(sym, "SER_")) sum->expCom = 1;
    if (astarts_ci(sym, "CDC_") || astarts_ci(sym, "TCD_") || astarts_ci(sym, "ACM_"))
        sum->expCdc = 1;
}

static U count_token_in_buf(const B *buf, U len, U startAt, const char *kw) {
    U kwLen = 0;
    while (kw[kwLen]) kwLen++;
    if (!kwLen || len < kwLen) return 0;
    U hits = 0;
    // ASCII case-insensitive match
    for (U i = startAt; i + kwLen <= len; i++) {
        U j = 0;
        while (j < kwLen && upper_a((char)buf[i + j]) == upper_a(kw[j])) j++;
        if (j == kwLen) { hits++; i += kwLen - 1u; }
    }
    // UTF-16LE case-insensitive match
    U wbytes = kwLen * 2u;
    for (U i = startAt; i + wbytes <= len; i++) {
        U j = 0;
        while (j < kwLen && buf[i + j * 2u + 1u] == 0 &&
               upper_a((char)buf[i + j * 2u]) == upper_a(kw[j])) j++;
        if (j == kwLen) { hits++; i += wbytes - 1u; }
    }
    return hits;
}

static void scan_file_keywords(U fh, U fsize, DllSummary *sum) {
    static const char * const ndisKw[] = {
        "NdisMRegisterMiniport", "NdisInitializeWrapper", "NdisMIndicate", "NdisOpenConfiguration", 0
    };
    static const char * const ncmKw[] = {
        "USBCDCNCM", "CDC_NCM", "NCMH", "NCM0", "RNDIS", "Ethernet", 0
    };
    static const char * const serKw[] = {
        "COM_Init", "CDC_Init", "SetCommState", "LineCoding", "Serial", "Modem", 0
    };
    U limit = fsize < 1048576u ? fsize : 1048576u;
    if (SetFilePointer(fh, 0, 0, 0) == 0xffffffffu) return;
    U pos = 0, carry = 0;
    while (pos < limit) {
        U want = limit - pos;
        if (want > SCAN_CHUNK) want = SCAN_CHUNK;
        U got = 0;
        if (!ReadFile(fh, scanBuf + carry, want, &got, 0) || !got) break;
        U total = carry + got;
        U startAt = carry > 24u ? carry - 23u : (carry ? 0u : 0u);
        for (U k = 0; ndisKw[k]; k++) sum->kwNdis += count_token_in_buf(scanBuf, total, startAt, ndisKw[k]);
        for (U k = 0; ncmKw[k]; k++) sum->kwNcm += count_token_in_buf(scanBuf, total, startAt, ncmKw[k]);
        for (U k = 0; serKw[k]; k++) sum->kwSerial += count_token_in_buf(scanBuf, total, startAt, serKw[k]);
        pos += got;
        if (total >= SCAN_OVERLAP) {
            for (U i = 0; i < SCAN_OVERLAP; i++) scanBuf[i] = scanBuf[total - SCAN_OVERLAP + i];
            carry = SCAN_OVERLAP;
        } else {
            carry = total;
        }
    }
    out_field(L"kw: ndis=", sum->kwNdis);
    out_field(L" ncm=", sum->kwNcm);
    out_field(L" serial=", sum->kwSerial);
    out_nl();
}

static void probe_module_exports(const C *fullPath, const C *shortName, DllSummary *sum) {
    static const C * const syms[] = {
        L"USBDeviceAttach", L"USBInstallDriver", L"USBUnInstallDriver",
        L"DriverEntry", L"DllEntry", L"NCM_Init", L"ETH_Init",
        L"COM_Init", L"COM_Deinit", L"COM_Open", L"COM_Read", L"COM_Write", L"COM_IOControl",
        L"CDC_Init", L"CDC_Open", L"ACM_Init", L"SER_Init", L"USB_Init", L"TCD_Init", 0
    };
    static const char * const symsA[] = {
        "USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver",
        "DriverEntry", "DllEntry", "NCM_Init", "ETH_Init",
        "COM_Init", "COM_Deinit", "COM_Open", "COM_Read", "COM_Write", "COM_IOControl",
        "CDC_Init", "CDC_Open", "ACM_Init", "SER_Init", "USB_Init", "TCD_Init", 0
    };
    U h = GetModuleHandleW(shortName);
    U mode = 0;
    int needFree = 0;
    if (h) {
        mode = 1;
    } else if (pLoadLibraryExW && pFreeLibrary) {
        // LOAD_LIBRARY_AS_DATAFILE = 2 (no DllMain execution)
        h = pLoadLibraryExW(fullPath, 0, 2u);
        if (h) { mode = 2; needFree = 1; }
    }
    sum->modProbeMode = mode;
    out_field(L"modProbe mode=", mode);
    if (!h) {
        out_field(L" err=", GetLastError());
        out_nl();
        return;
    }
    out_nl();
    U hits = 0;
    for (U i = 0; syms[i]; i++) {
        void *fn = GetProcAddressW(h, syms[i]);
        if (fn) {
            hits++;
            out_s(L"probeExp: "); out_s(syms[i]); out_nl();
            classify_export(symsA[i], sum);
        }
    }
    out_field(L"probeExpHits=", hits); out_nl();
    if (needFree && h) pFreeLibrary(h);
}

static void inspect_dll(const C *path, const C *shortName, DllSummary *sum) {
    out_s(L"\r\n-- DLL: "); out_clean_w(path, 260); out_line(L" --");
    flush_now();
    U fh = CreateFileW(path, 0x80000000u, 3u, 0, 3u, 0, 0);
    if (fh == 0xffffffffu) {
        out_field(L"openErr=", GetLastError()); out_nl();
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    U fsize = GetFileSize(fh, 0);
    if (fsize == 0xffffffffu || fsize >= 0x80000000u || fsize < 64u) {
        out_line(L"invalid file size");
        CloseHandle(fh);
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    if (!read_at(fh, fsize, 0, peHdr, 64u) || peHdr[0] != 'M' || peHdr[1] != 'Z') {
        out_line(L"not MZ");
        CloseHandle(fh);
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    U lfanew = rd32(peHdr + 60u);
    B fhdr[24];
    if (lfanew > fsize - 24u || !read_at(fh, fsize, lfanew, fhdr, 24u) ||
        fhdr[0] != 'P' || fhdr[1] != 'E' || fhdr[2] != 0 || fhdr[3] != 0) {
        out_line(L"not PE");
        CloseHandle(fh);
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    U machine = rd16(fhdr + 4u);
    U numSec = rd16(fhdr + 6u);
    U optSize = rd16(fhdr + 20u);
    U optOff = lfanew + 24u;
    if (optSize < 96u || optSize > 512u || numSec > 64u ||
        optOff > fsize || optSize > fsize - optOff ||
        !read_at(fh, fsize, optOff, optBuf, optSize) || rd16(optBuf) != 0x10bu) {
        out_line(L"unsupported PE header");
        CloseHandle(fh);
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    U secOff = optOff + optSize;
    U secBytes = numSec * 40u;
    if (secOff > fsize || secBytes > fsize - secOff ||
        (secBytes && !read_at(fh, fsize, secOff, secBuf, secBytes))) {
        out_line(L"section read error");
        CloseHandle(fh);
        probe_module_exports(path, shortName, sum);
        flush_now();
        return;
    }
    sum->peOk = 1u;
    out_field(L"size=", fsize);
    out_s(L" machine="); out_hex(machine, 4);
    out_field(L" sections=", numSec);
    out_nl();

    U numDirs = rd32(optBuf + 92u);
    if (numDirs >= 1u && optSize >= 104u) {
        U expRva = rd32(optBuf + 96u), expSize = rd32(optBuf + 100u);
        U expOff = 0, expAvail = 0;
        if (expRva && expSize &&
            rva_to_off(expRva, numSec, secBuf, fsize, &expOff, &expAvail) && expAvail >= 40u) {
            B ed[40];
            if (read_at(fh, fsize, expOff, ed, 40u)) {
                U base = rd32(ed + 16u), nFuncs = rd32(ed + 20u), nNames = rd32(ed + 24u), namesRva = rd32(ed + 32u);
                out_field(L"exports: funcs=", nFuncs);
                out_field(L" names=", nNames);
                out_field(L" base=", base);
                out_nl();
                U nOff = 0, nAvail = 0;
                if (nNames && namesRva && rva_to_off(namesRva, numSec, secBuf, fsize, &nOff, &nAvail)) {
                    U maxByAvail = nAvail >> 2;
                    U limit = nNames < 128u ? nNames : 128u;
                    if (maxByAvail < limit) limit = maxByAvail;
                    if (limit && read_at(fh, fsize, nOff, peWork, limit * 4u)) {
                        char sym[96];
                        for (U i = 0; i < limit && !ioError && !truncated; i++) {
                            U srva = rd32(peWork + i * 4u);
                            if (read_cstr_rva(fh, fsize, srva, numSec, secBuf, sym, sizeof(sym))) {
                                out_s(L"exp: "); out_clean_a(sym, sizeof(sym)); out_nl();
                                classify_export(sym, sum);
                            } else {
                                out_line(L"exp: <invalid>");
                            }
                        }
                        if (nNames > limit) out_line(L"exp: [limit]");
                    }
                }
            }
        }
    }

    if (numDirs >= 2u && optSize >= 112u) {
        U impRva = rd32(optBuf + 104u), impSize = rd32(optBuf + 108u);
        U impOff = 0, impAvail = 0;
        if (impRva && impSize && rva_to_off(impRva, numSec, secBuf, fsize, &impOff, &impAvail)) {
            static B impDescs[640];
            U availDesc = impAvail >= 20u ? (impAvail < 640u ? impAvail : 640u) : 0u;
            U count = 0;
            while ((count + 1u) * 20u <= availDesc && count < 32u) count++;
            if (count && read_at(fh, fsize, impOff, impDescs, count * 20u)) {
                for (U i = 0; i < count && !ioError && !truncated; i++) {
                    const B *d = impDescs + i * 20u;
                    U oft = rd32(d), tds = rd32(d + 4u), fwc = rd32(d + 8u), nrva = rd32(d + 12u), ft = rd32(d + 16u);
                    if (!oft && !tds && !fwc && !nrva && !ft) break;
                    char dllName[64];
                    if (!read_cstr_rva(fh, fsize, nrva, numSec, secBuf, dllName, sizeof(dllName))) {
                        out_line(L"impDLL: <invalid>");
                        continue;
                    }
                    if (aeq_ci(dllName, "NDIS.dll")) sum->importNdis = 1u;
                    if (aeq_ci(dllName, "USBD.dll")) sum->importUsbd = 1u;
                    out_s(L"impDLL: "); out_clean_a(dllName, sizeof(dllName)); out_nl();
                    if (aeq_ci(dllName, "COREDLL.dll")) continue;
                    U thunkRva = oft ? oft : ft;
                    U tOff = 0, tAvail = 0;
                    if (!thunkRva || !rva_to_off(thunkRva, numSec, secBuf, fsize, &tOff, &tAvail)) continue;
                    U tCount = tAvail >> 2;
                    if (tCount > 64u) tCount = 64u;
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
                            }
                        }
                    }
                }
            }
        }
    }

    scan_file_keywords(fh, fsize, sum);
    CloseHandle(fh);
    flush_now();
}

int entry(void) {
    U n = GetModuleFileNameW(0, exePath, 260u);
    U dirLen = 0;
    for (U i = 0; i < n && i < 260u; i++) {
        if (exePath[i] == L'\\') dirLen = i + 1u;
    }
    U core = GetModuleHandleW(L"coredll.dll");
    if (core) {
        pFlushFileBuffers = (PFN_FlushFileBuffers)GetProcAddressW(core, L"FlushFileBuffers");
        pLoadLibraryExW = (PFN_LoadLibraryExW)GetProcAddressW(core, L"LoadLibraryExW");
        pFreeLibrary = (PFN_FreeLibrary)GetProcAddressW(core, L"FreeLibrary");
        pRegOpen = (PFN_RegOpenKeyExW)GetProcAddressW(core, L"RegOpenKeyExW");
        pRegEnumK = (PFN_RegEnumKeyExW)GetProcAddressW(core, L"RegEnumKeyExW");
        pRegEnumV = (PFN_RegEnumValueW)GetProcAddressW(core, L"RegEnumValueW");
        pRegQuery = (PFN_RegQueryValueExW)GetProcAddressW(core, L"RegQueryValueExW");
        pRegClose = (PFN_RegCloseKey)GetProcAddressW(core, L"RegCloseKey");
    }

    ver.size = sizeof(ver);
    if (!GetVersionExW(&ver)) ver.size = 0;
    GetSystemInfo(&sys);
    mem.size = sizeof(mem);
    GlobalMemoryStatus(&mem);

    U err = create_report_file(dirLen);
    if (err) {
        msgLen = 0;
        msg_s(L"只读检查未开始（");
        msg_s(failStage ? failStage : L"File");
        msg_s(L" err="); msg_u(err);
        msg_s(L"）。请确认从 \\USB Disk\\CEProbe\\ 运行。");
        msg_c(0);
        MessageBoxW(0, msgBuf, CAP, 0x40000u);
        return 1;
    }

    out_c(0xFEFFu);
    out_line(HEADER_LINE);
    out_s(L"EXE: "); out_clean_w(exePath, 260); out_nl();
    if (ver.size) {
        out_field(L"OS ", ver.major); out_field(L".", ver.minor);
        out_field(L" build ", ver.build); out_nl();
    }
    out_field(L"Display ", (U)GetSystemMetrics(0));
    out_field(L" x ", (U)GetSystemMetrics(1)); out_nl();
    out_field(L"RAM MiB free/total ", mem.freeRam >> 20);
    out_field(L"/", mem.ram >> 20); out_nl();
    flush_now();

    check_files();
    probe_registry();

    out_section(L"DLL Inspection");
    inspect_dll(L"\\Windows\\UsbCdcDriver.dll", L"UsbCdcDriver.dll", &cdcSum);
    inspect_dll(L"\\Windows\\UsbSerialDriver.dll", L"UsbSerialDriver.dll", &serSum);

    out_section(L"Summary");
    out_field(L"summary31=1 cdcFile=", filePresent[0]);
    out_field(L" serialFile=", filePresent[1]);
    out_field(L" ncmFile=", filePresent[2]);
    out_field(L" ndisFile=", filePresent[6]);
    out_field(L" tcpip6File=", filePresent[7]);
    out_nl();
    out_field(L"cdcPeOk=", cdcSum.peOk);
    out_field(L" cdcModMode=", cdcSum.modProbeMode);
    out_field(L" cdcImportNdis=", cdcSum.importNdis);
    out_field(L" cdcImportUsbd=", cdcSum.importUsbd);
    out_nl();
    out_field(L"cdcExpUsbAttach=", cdcSum.expUsbAttach);
    out_field(L" cdcExpDriverEntry=", cdcSum.expDriverEntry);
    out_field(L" cdcExpCom=", cdcSum.expCom);
    out_field(L" cdcExpCdc=", cdcSum.expCdc);
    out_nl();
    out_field(L"cdcKwNdis=", cdcSum.kwNdis);
    out_field(L" cdcKwNcm=", cdcSum.kwNcm);
    out_field(L" cdcKwSerial=", cdcSum.kwSerial);
    out_nl();
    out_field(L"serPeOk=", serSum.peOk);
    out_field(L" serModMode=", serSum.modProbeMode);
    out_field(L" serImportNdis=", serSum.importNdis);
    out_field(L" serExpUsbAttach=", serSum.expUsbAttach);
    out_field(L" serExpCom=", serSum.expCom);
    out_nl();
    out_line(L"Read-only check. No registry writes, no OEM DLL copies, no phone required.");
    out_line(L"[END]");
    flush_now();
    CloseHandle(outHandle);
    outHandle = 0;

    msgLen = 0;
    if (ioError) {
        msg_s(L"报告写入异常 err="); msg_u(ioError);
    } else {
        msg_s(L"检查完成，已保存 ");
        msg_s(outPath + dirLen);
        msg_s(L"\r\n");
        if (cdcSum.importNdis || cdcSum.expDriverEntry || cdcSum.kwNdis || cdcSum.kwNcm) {
            msg_s(L"发现 NDIS/NCM 线索，请带回报告分析。");
        } else if (cdcSum.expCom || cdcSum.expCdc || cdcSum.kwSerial) {
            msg_s(L"仅见串口/CDC-ACM 特征，未见 NDIS/NCM。");
        } else {
            msg_s(L"已记录文件与注册表信息，请带回报告分析。");
        }
    }
    msg_c(0);
    MessageBoxW(0, msgBuf, CAP, 0x40000u);
    return ioError ? 1 : 0;
}
