/* BT96: One-shot read-only probe for WinCE 6 (Audi A4L / Roadrover I9).
 *
 * Strictly read-only on system/registry/OEM flash:
 *   - NEVER writes to registry, \StaticStore\, \Windows\, or \Temp\.
 *   - NEVER loads any OEM DLL (no LoadLibraryW import).
 *   - Writes strictly one auto-incremented UTF-16LE BOM report:
 *       \Storage Card\CEProbe\BT9600.TXT .. BT9699.TXT
 *     (fallback \Storage Card\BT9600.TXT if CEProbe folder is absent).
 *   - Flushes and closes the report handle after EVERY stage so Stages 1-4
 *     are guaranteed persisted even if Stage 5 ARMv6 execution traps.
 *   - Redacts sensitive identifiers (MAC, serial, UUID, IMEI, keys, tokens).
 */
typedef unsigned int U;
typedef unsigned char B;
typedef unsigned short C;

#define BAD 0xffffffffu
#define COUNT(x) (sizeof(x) / sizeof((x)[0]))
#define HKLM 0x80000002u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u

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

extern U CreateFileW(const C *, U, U, void *, U, U, U);
extern U CloseHandle(U);
extern U GetLastError(void);
extern U GetFileSize(U, U *);
extern U SetFilePointer(U, int, int *, U);
extern U ReadFile(U, void *, U, U *, void *);
extern U WriteFile(U, const void *, U, U *, void *);
extern U FindFirstFileW(const C *, Win32FindDataW *);
extern U FindNextFileW(U, Win32FindDataW *);
extern U FindClose(U);
extern U GetModuleHandleW(const C *);
extern U MessageBoxW(U, const C *, const C *, U);
extern void *GetProcAddressW(U, const C *);

typedef U (*FnRegOpen)(U, const C *, U, U, U *);
typedef U (*FnRegQuery)(U, const C *, U *, U *, void *, U *);
typedef U (*FnRegEnumVal)(U, U, C *, U *, U *, U *, B *, U *);
typedef U (*FnRegEnumKey)(U, U, C *, U *, U *, C *, U *, void *);
typedef U (*FnRegClose)(U);

static FnRegOpen regOpen;
static FnRegQuery regQuery;
static FnRegEnumVal regEnumVal;
static FnRegEnumKey regEnumKey;
static FnRegClose regClose;

static C pathPrimary[] = L"\\Storage Card\\CEProbe\\BT9600.TXT";
static C pathFallback[] = L"\\Storage Card\\BT9600.TXT";
static C *activePath;
static C buffer[32768];
static B fileBuf[4096];
static B valBuf[520];
static C startupDir[260];
static U used, overflow, offset;
static Win32FindDataW g_fd;
static C g_subName[128];
static C g_valName[128];
static C g_fullPath[320];
static C g_iniSubDirs[32][64];

static void put(C c) {
    if (used < COUNT(buffer)) buffer[used++] = c;
    else overflow = 1u;
}
static void out(const C *s) {
    while (*s) put(*s++);
}
static void nl(void) {
    put(13u);
    put(10u);
}
static void num(U n) {
    if (n >= 10u) num(n / 10u);
    put((C)(L'0' + (n % 10u)));
}
static void hex_nibble(U v) {
    v &= 15u;
    put((C)(v < 10u ? (L'0' + v) : (L'A' + (v - 10u))));
}
static void hex_byte(U v) {
    hex_nibble(v >> 4);
    hex_nibble(v);
}
static void hex32(U v) {
    out(L"0x");
    for (int shift = 28; shift >= 0; shift -= 4) {
        hex_nibble(v >> (U)shift);
    }
}
static void field(const C *k, U n) {
    out(k);
    num(n);
}
static U wlen(const C *s) {
    U n = 0u;
    while (s[n]) n++;
    return n;
}
static void wcopy(C *dst, U cap, const C *src) {
    U i = 0u;
    while (src[i] && i + 1u < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}
static void wjoin3(C *dst, U cap, const C *a, const C *b, const C *c) {
    U i = 0u;
    const C *parts[3];
    parts[0] = a;
    parts[1] = b;
    parts[2] = c;
    for (U p = 0u; p < 3u; p++) {
        const C *s = parts[p];
        if (!s) continue;
        while (*s && i + 1u < cap) dst[i++] = *s++;
    }
    dst[i] = 0;
}
static C wlower(C c) {
    return (c >= L'A' && c <= L'Z') ? (C)(c + 32u) : c;
}
static U w_contains_ci(const C *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0u;
    for (U i = 0u; hay[i]; i++) {
        U j = 0u;
        while (needle[j] && hay[i + j] &&
               wlower(hay[i + j]) == (C)(B)needle[j]) {
            j++;
        }
        if (!needle[j]) return 1u;
    }
    return 0u;
}
static U w_eq_ci(const C *a, const char *b) {
    U i = 0u;
    while (a[i] && b[i]) {
        if (wlower(a[i]) != (C)(B)b[i]) return 0u;
        i++;
    }
    return (a[i] == 0u && b[i] == 0) ? 1u : 0u;
}
static U is_dot_dir(const C *n) {
    return (n[0] == L'.' && (n[1] == 0 || (n[1] == L'.' && n[2] == 0))) ? 1u : 0u;
}
static U ends_with_ini(const C *n) {
    U len = wlen(n);
    if (len < 4u) return 0u;
    return (n[len - 4u] == L'.' &&
            wlower(n[len - 3u]) == L'i' &&
            wlower(n[len - 2u]) == L'n' &&
            wlower(n[len - 1u]) == L'i') ? 1u : 0u;
}
static U is_interesting_ini(const C *n) {
    return (w_contains_ci(n, "nav") || w_contains_ci(n, "config") ||
            w_contains_ci(n, "boot") || w_contains_ci(n, "sys") ||
            w_contains_ci(n, "set") || w_contains_ci(n, "touch")) ? 1u : 0u;
}
static U is_sensitive_name(const C *name) {
    if (!name || !name[0]) return 0u;
    if (w_eq_ci(name, "id") || w_eq_ci(name, "pin") || w_eq_ci(name, "key") ||
        w_eq_ci(name, "uid") || w_eq_ci(name, "sn") || w_eq_ci(name, "pwd")) {
        return 1u;
    }
    if (w_contains_ci(name, "serial") || w_contains_ci(name, "mac") ||
        w_contains_ci(name, "imei") || w_contains_ci(name, "imsi") ||
        w_contains_ci(name, "iccid") || w_contains_ci(name, "uuid") ||
        w_contains_ci(name, "guid") || w_contains_ci(name, "btaddr") ||
        w_contains_ci(name, "bt_addr") || w_contains_ci(name, "bthaddr") ||
        w_contains_ci(name, "password") || w_contains_ci(name, "passwd") ||
        w_contains_ci(name, "passkey") || w_contains_ci(name, "secret") ||
        w_contains_ci(name, "token") || w_contains_ci(name, "license") ||
        w_contains_ci(name, "regcode") || w_contains_ci(name, "deviceid") ||
        w_contains_ci(name, "device_id") || w_contains_ci(name, "hostid") ||
        w_contains_ci(name, "host_id") || w_contains_ci(name, "uniqueid") ||
        w_contains_ci(name, "productid") || w_contains_ci(name, "hwid")) {
        return 1u;
    }
    return 0u;
}
static U is_sensitive_ascii_key(const char *k) {
    C tmp[64];
    U i = 0u;
    while (k[i] && i < 63u) {
        tmp[i] = (C)(B)k[i];
        i++;
    }
    tmp[i] = 0;
    return is_sensitive_name(tmp);
}
static U is_oem_sw_subkey(const C *name) {
    return (w_contains_ci(name, "roadrover") || w_contains_ci(name, "i9") ||
            w_contains_ci(name, "caska") || w_contains_ci(name, "cis")) ? 1u : 0u;
}
static U is_touch_driver_subkey(const C *name) {
    return (w_contains_ci(name, "touch") || w_contains_ci(name, "tsc") ||
            w_contains_ci(name, "adc") || w_contains_ci(name, "panel") ||
            w_contains_ci(name, "utl") || w_contains_ci(name, "pmo")) ? 1u : 0u;
}

/* Create auto-incremented report file (CREATE_NEW=1, never overwrites). */
static U create_in(C *target, U len) {
    for (U i = 0u; i < 100u; i++) {
        target[len - 6u] = (C)(L'0' + (i / 10u));
        target[len - 5u] = (C)(L'0' + (i % 10u));
        U h = CreateFileW(target, 0x40000000u, 0u, 0, 1u, 0x80u, 0);
        if (h != BAD && h != 0u) return h;
        U e = GetLastError();
        if (e != 80u && e != 183u) break;
    }
    return BAD;
}
static U create_report(void) {
    U h = create_in(pathPrimary, wlen(pathPrimary));
    if (h != BAD) {
        activePath = pathPrimary;
        return h;
    }
    if (GetLastError() == 3u) {
        h = create_in(pathFallback, wlen(pathFallback));
        if (h != BAD) {
            activePath = pathFallback;
            return h;
        }
    }
    return BAD;
}
/* Close the SD handle after every stage so partial evidence survives traps. */
static U save(U h) {
    if (h == BAD && used == 0u) return overflow ? 0u : 1u;
    if (h == BAD) {
        h = CreateFileW(activePath, 0x40000000u, 0u, 0, 3u, 0x80u, 0);
        if (h == BAD || h == 0u) return 0u;
        if (SetFilePointer(h, 0, 0, 2u) != offset) {
            CloseHandle(h);
            return 0u;
        }
    }
    U n = 0u;
    U bytes = used * 2u;
    U ok = (!overflow && WriteFile(h, buffer, bytes, &n, 0) && n == bytes) ? 1u : 0u;
    if (!CloseHandle(h)) ok = 0u;
    used = 0u;
    offset += n;
    return ok;
}

static void emit_reg_value_data(U type, const B *data, U len) {
    if (type == 1u || type == 2u) { /* REG_SZ / REG_EXPAND_SZ */
        U chars = len >> 1;
        if (chars > 256u) chars = 256u;
        for (U i = 0u; i < chars; i++) {
            C ch = (C)(data[i * 2u] | ((U)data[i * 2u + 1u] << 8));
            if (ch == 0u) break;
            put(ch < 32u ? L' ' : ch);
        }
    } else if (type == 7u) { /* REG_MULTI_SZ */
        U chars = len >> 1;
        if (chars > 256u) chars = 256u;
        U prevZero = 0u;
        for (U i = 0u; i < chars; i++) {
            C ch = (C)(data[i * 2u] | ((U)data[i * 2u + 1u] << 8));
            if (ch == 0u) {
                if (prevZero) break;
                prevZero = 1u;
                put(L'|');
            } else {
                prevZero = 0u;
                put(ch < 32u ? L' ' : ch);
            }
        }
    } else if (type == 4u && len >= 4u) { /* REG_DWORD */
        U v = (U)data[0] | ((U)data[1] << 8) | ((U)data[2] << 16) | ((U)data[3] << 24);
        num(v);
        out(L" (");
        hex32(v);
        put(L')');
    } else if (type == 3u) { /* REG_BINARY */
        U lim = len > 64u ? 64u : len;
        out(L"BIN[");
        num(len);
        out(L"]:");
        for (U i = 0u; i < lim; i++) hex_byte(data[i]);
        if (len > 64u) out(L"...");
    } else {
        out(L"type=");
        num(type);
        out(L" len=");
        num(len);
    }
}

static void dump_reg_key(const C *subkey, U captureStartup, U recurseLimit) {
    U k = 0u;
    U rc = regOpen(HKLM, subkey, 0u, 0u, &k);
    out(L"KEY ");
    out(subkey);
    field(L" rc=", rc);
    nl();
    if (rc != 0u) return;

    if (regEnumVal) {
        for (U idx = 0u; idx < 96u; idx++) {
            U nameLen = COUNT(g_valName) - 1u;
            U dataLen = sizeof(valBuf);
            U type = 0u;
            g_valName[0] = 0;
            rc = regEnumVal(k, idx, g_valName, &nameLen, 0, &type, valBuf, &dataLen);
            if (rc == 259u) break; /* ERROR_NO_MORE_ITEMS */
            if (rc != 0u) {
                if (rc == 234u) { /* ERROR_MORE_DATA */
                    out(L"  VAL ");
                    out(g_valName[0] ? g_valName : L"(default)");
                    out(L"=ERR_MORE_DATA");
                    nl();
                    continue;
                }
                field(L"  VAL_ENUM_ERR=", rc);
                nl();
                break;
            }
            if (nameLen < COUNT(g_valName)) g_valName[nameLen] = 0;
            else g_valName[COUNT(g_valName) - 1u] = 0;
            if (dataLen > sizeof(valBuf)) dataLen = sizeof(valBuf);
            out(L"  VAL ");
            out(g_valName[0] ? g_valName : L"(default)");
            out(L" (t");
            num(type);
            out(L")=");
            if (is_sensitive_name(g_valName)) {
                out(L"[REDACTED]");
            } else {
                emit_reg_value_data(type, valBuf, dataLen);
                if (captureStartup && w_eq_ci(g_valName, "StartUp") &&
                    (type == 1u || type == 2u) && dataLen >= 2u) {
                    U chars = dataLen >> 1;
                    if (chars > 255u) chars = 255u;
                    U j = 0u;
                    for (; j < chars; j++) {
                        C ch = (C)(valBuf[j * 2u] | ((U)valBuf[j * 2u + 1u] << 8));
                        if (!ch) break;
                        startupDir[j] = ch;
                    }
                    startupDir[j] = 0;
                }
            }
            nl();
            if (used > 28000u && !save(BAD)) {
                regClose(k);
                return;
            }
        }
    } else {
        out(L"  REG_ENUM_VAL_UNAVAILABLE");
        nl();
    }

    if (regEnumKey && recurseLimit > 0u) {
        U subCount = 0u;
        for (U idx = 0u; idx < 128u; idx++) {
            U nameLen = COUNT(g_subName) - 1u;
            g_subName[0] = 0;
            rc = regEnumKey(k, idx, g_subName, &nameLen, 0, 0, 0, 0);
            if (rc == 259u) break;
            if (rc != 0u) {
                field(L"  SUB_ENUM_ERR=", rc);
                nl();
                break;
            }
            if (nameLen < COUNT(g_subName)) g_subName[nameLen] = 0;
            else g_subName[COUNT(g_subName) - 1u] = 0;
            subCount++;
            out(L"  SUB ");
            out(g_subName);
            nl();
            if (recurseLimit == 2u && is_oem_sw_subkey(g_subName) && used < 28000u) {
                wjoin3(g_fullPath, COUNT(g_fullPath), subkey, L"\\", g_subName);
                dump_reg_key(g_fullPath, 0u, 0u);
            }
        }
        field(L"  subCount=", subCount);
        nl();
    }
    regClose(k);
}

static void scan_builtin_touch(void) {
    U k = 0u;
    U rc = regOpen(HKLM, L"Drivers\\BuiltIn", 0u, 0u, &k);
    out(L"KEY Drivers\\BuiltIn (touch/tsc/adc/panel/utl/pmo filter)");
    field(L" rc=", rc);
    nl();
    if (rc != 0u || !regEnumKey) {
        if (rc == 0u) regClose(k);
        return;
    }
    for (U idx = 0u; idx < 128u; idx++) {
        U nameLen = COUNT(g_subName) - 1u;
        g_subName[0] = 0;
        rc = regEnumKey(k, idx, g_subName, &nameLen, 0, 0, 0, 0);
        if (rc == 259u) break;
        if (rc != 0u) break;
        if (nameLen < COUNT(g_subName)) g_subName[nameLen] = 0;
        else g_subName[COUNT(g_subName) - 1u] = 0;

        U match = is_touch_driver_subkey(g_subName);
        if (!match && regQuery) {
            U sk = 0u;
            if (regOpen(k, g_subName, 0u, 0u, &sk) == 0u) {
                U dlen = sizeof(valBuf), dtype = 0u;
                if (regQuery(sk, L"Dll", 0, &dtype, valBuf, &dlen) == 0u &&
                    (dtype == 1u || dtype == 2u) && dlen >= 2u) {
                    C dllStr[64];
                    U chars = dlen >> 1;
                    if (chars > 63u) chars = 63u;
                    U j = 0u;
                    for (; j < chars; j++) {
                        C ch = (C)(valBuf[j * 2u] | ((U)valBuf[j * 2u + 1u] << 8));
                        if (!ch) break;
                        dllStr[j] = ch;
                    }
                    dllStr[j] = 0;
                    if (is_touch_driver_subkey(dllStr)) match = 1u;
                }
                regClose(sk);
            }
        }
        if (match) {
            wjoin3(g_fullPath, COUNT(g_fullPath), L"Drivers\\BuiltIn\\", g_subName, 0);
            dump_reg_key(g_fullPath, 0u, 1u);
        }
    }
    regClose(k);
}

static void stage1_autostart_reg(void) {
    out(L"[AUTOSTART_REG]");
    nl();
    if (!regOpen || !regClose) {
        out(L"REG_UNAVAILABLE");
        nl();
        return;
    }
    dump_reg_key(L"init", 0u, 1u);
    dump_reg_key(L"Explorer\\Shell Folders", 1u, 1u);
    dump_reg_key(L"System\\StorageManager\\Profiles\\SDMemory", 0u, 1u);
    dump_reg_key(L"System\\StorageManager\\Profiles\\MMC", 0u, 1u);
    dump_reg_key(L"System\\CurrentControlSet\\Control\\Power", 0u, 1u);
    dump_reg_key(L"Software", 0u, 2u);
}

static void dump_dir_listing(const C *dirPath) {
    C pat[300];
    wjoin3(pat, COUNT(pat), dirPath, L"\\*", 0);
    out(L"DIR ");
    out(dirPath);
    nl();
    U h = FindFirstFileW(pat, &g_fd);
    if (h == BAD) {
        field(L"  FIND_ERR=", GetLastError());
        nl();
        return;
    }
    U cnt = 0u;
    do {
        if (is_dot_dir(g_fd.cFileName)) continue;
        cnt++;
        out((g_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? L"  [D] " : L"  [F] ");
        out(g_fd.cFileName);
        field(L" sz=", g_fd.nFileSizeLow);
        nl();
    } while (cnt < 64u && FindNextFileW(h, &g_fd));
    FindClose(h);
    field(L"  count=", cnt);
    nl();
}

static void emit_safe_ini_line(const char *line, U len) {
    /* Strip trailing CR/LF */
    while (len > 0u && (line[len - 1u] == '\r' || line[len - 1u] == '\n')) len--;
    if (len == 0u) return;

    /* Extract key before '=' (if present) for privacy redaction */
    char key[64];
    U eq = BAD;
    for (U i = 0u; i < len; i++) {
        if (line[i] == '=') {
            eq = i;
            break;
        }
    }
    U redact = 0u;
    if (eq != BAD) {
        U start = 0u;
        while (start < eq && (line[start] == ' ' || line[start] == '\t')) start++;
        U end = eq;
        while (end > start && (line[end - 1u] == ' ' || line[end - 1u] == '\t')) end--;
        U kn = 0u;
        for (U i = start; i < end && kn < 63u; i++) {
            key[kn++] = line[i];
        }
        key[kn] = 0;
        if (is_sensitive_ascii_key(key)) redact = 1u;
    }

    out(L"  ");
    U emitLen = redact ? (eq + 1u) : len;
    for (U i = 0u; i < emitLen; i++) {
        B ch = (B)line[i];
        if ((ch >= 0x20u && ch <= 0x7Eu) || ch == '\t') {
            put((C)ch);
        } else {
            out(L"\\x");
            hex_byte(ch);
        }
    }
    if (redact) out(L"[REDACTED]");
    nl();
}

static void dump_ini_readonly(const C *filePath, U maxBytes) {
    out(L"INI ");
    out(filePath);
    nl();
    U h = CreateFileW(filePath, 0x80000000u, 3u, 0, 3u, 0u, 0);
    if (h == BAD || h == 0u) {
        field(L"  OPEN_ERR=", GetLastError());
        nl();
        return;
    }
    U high = 0u;
    U sz = GetFileSize(h, &high);
    field(L"  bytes=", sz);
    nl();
    if (high != 0u || sz == BAD || sz > maxBytes) {
        out(L"  SIZE_SKIP");
        nl();
        CloseHandle(h);
        return;
    }
    if (sz == 0u) {
        out(L"  EMPTY");
        nl();
        CloseHandle(h);
        return;
    }
    U got = 0u;
    if (!ReadFile(h, fileBuf, sz, &got, 0) || got != sz) {
        field(L"  READ_ERR=", GetLastError());
        field(L" got=", got);
        nl();
        CloseHandle(h);
        return;
    }
    CloseHandle(h);

    /* Convert UTF-16LE BOM text to ASCII-safe line bytes, else scan raw bytes directly. */
    U isUtf16 = (sz >= 2u && fileBuf[0] == 0xFFu && fileBuf[1] == 0xFEu) ? 1u : 0u;
    out(isUtf16 ? L"  enc=UTF16LE" : L"  enc=RAW");
    nl();

    char line[320];
    U lpos = 0u;
    if (isUtf16) {
        for (U i = 2u; i + 1u < sz; i += 2u) {
            C ch = (C)(fileBuf[i] | ((U)fileBuf[i + 1u] << 8));
            if (ch == L'\n') {
                emit_safe_ini_line(line, lpos);
                lpos = 0u;
            } else if (ch != L'\r' && lpos < sizeof(line) - 6u) {
                if (ch >= 0x20u && ch <= 0x7Eu) line[lpos++] = (char)ch;
                else if (ch == L'\t') line[lpos++] = '\t';
                else {
                    line[lpos++] = (char)(ch & 0xFFu);
                }
            }
        }
    } else {
        for (U i = 0u; i < sz; i++) {
            B b = fileBuf[i];
            if (b == '\n') {
                emit_safe_ini_line(line, lpos);
                lpos = 0u;
            } else if (b != '\r' && lpos < sizeof(line) - 1u) {
                line[lpos++] = (char)b;
            }
        }
    }
    if (lpos > 0u) emit_safe_ini_line(line, lpos);
}

static void stage2_oem_configs(void) {
    out(L"[OEM_CONFIG_READONLY]");
    nl();
    if (startupDir[0]) {
        dump_dir_listing(startupDir);
    }
    if (!startupDir[0] || !w_eq_ci(startupDir, "\\Windows\\StartUp")) {
        dump_dir_listing(L"\\Windows\\StartUp");
    }
    dump_ini_readonly(L"\\StaticStore\\I9\\Navigator.ini", 4096u);
    dump_ini_readonly(L"\\StaticStore\\I9\\CONFIG.INI", 4096u);

    /* Scan \StaticStore\I9\*\*.ini (bounded to 16 INI files) */
    U subCnt = 0u;
    U h = FindFirstFileW(L"\\StaticStore\\I9\\*", &g_fd);
    if (h != BAD) {
        do {
            if (is_dot_dir(g_fd.cFileName)) continue;
            if ((g_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && subCnt < 32u) {
                wcopy(g_iniSubDirs[subCnt++], 64u, g_fd.cFileName);
            }
        } while (FindNextFileW(h, &g_fd));
        FindClose(h);
    }
    out(L"I9_SUBDIR_INIS");
    nl();
    U iniFound = 0u;
    for (U i = 0u; i < subCnt && iniFound < 16u; i++) {
        C pat[200];
        wjoin3(pat, COUNT(pat), L"\\StaticStore\\I9\\", g_iniSubDirs[i], L"\\*");
        U sh = FindFirstFileW(pat, &g_fd);
        if (sh == BAD) continue;
        do {
            if (is_dot_dir(g_fd.cFileName)) continue;
            if ((g_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0u &&
                ends_with_ini(g_fd.cFileName)) {
                iniFound++;
                wjoin3(g_fullPath, COUNT(g_fullPath), L"\\StaticStore\\I9\\", g_iniSubDirs[i], L"\\");
                U cur = wlen(g_fullPath);
                wcopy(g_fullPath + cur, COUNT(g_fullPath) - cur, g_fd.cFileName);
                out(L"  FOUND ");
                out(g_fullPath);
                field(L" sz=", g_fd.nFileSizeLow);
                nl();
                if (g_fd.nFileSizeLow <= 2048u && is_interesting_ini(g_fd.cFileName)) {
                    dump_ini_readonly(g_fullPath, 2048u);
                }
                if (iniFound >= 16u) break;
            }
        } while (FindNextFileW(sh, &g_fd));
        FindClose(sh);
    }
    field(L"  iniFound=", iniFound);
    nl();
}

static void stage3_touch_reg(void) {
    out(L"[TOUCH_REG]");
    nl();
    if (!regOpen || !regClose) {
        out(L"REG_UNAVAILABLE");
        nl();
        return;
    }
    dump_reg_key(L"HARDWARE\\DEVICEMAP\\TOUCH", 0u, 1u);
    dump_reg_key(L"Drivers\\BuiltIn\\Touch", 0u, 1u);
    dump_reg_key(L"Drivers\\BuiltIn\\TouchPanel", 0u, 1u);
    dump_reg_key(L"ControlPanel\\Pen", 0u, 1u);
    dump_reg_key(L"ControlPanel\\Stylus", 0u, 1u);
    scan_builtin_touch();
}

/* Isolated non-inline helper containing ONLY the 5 pure-integer ARMv6 SIMD/pack words.
 * Arguments (a=r0, b=r1, id=r2) avoid register shuffling bugs. */
__attribute__((noinline)) U armv6_test_fn(U a, U b, U id) {
    register U r0 __asm__("r0") = a;
    register U r1 __asm__("r1") = b;
    if (id == 0u) {
        __asm__ volatile(".inst 0xE6BF0F30" : "+r"(r0) :: "cc"); /* rev r0, r0 */
        return r0;
    }
    if (id == 1u) {
        __asm__ volatile(".inst 0xE6800811" : "+r"(r0) : "r"(r1) : "cc"); /* pkhbt r0, r0, r1, lsl #16 */
        return r0;
    }
    if (id == 2u) {
        __asm__ volatile(".inst 0xE6CF0070" : "+r"(r0) :: "cc"); /* uxtb16 r0, r0 */
        return r0;
    }
    if (id == 3u) {
        __asm__ volatile(".inst 0xE6100F11" : "+r"(r0) : "r"(r1) : "cc"); /* sadd16 r0, r0, r1 */
        return r0;
    }
    if (id == 4u) {
        __asm__ volatile(".inst 0xE780F110" : "+r"(r0) : "r"(r1) : "cc"); /* usad8 r0, r0, r1 */
        return r0;
    }
    return 0u;
}

static U stage5_armv6_probe(void) {
    U r_rev = armv6_test_fn(0x12345678u, 0u, 0u);
    U r_pkh = armv6_test_fn(0xAAAA1111u, 0xBBBB2222u, 1u);
    U r_uxt = armv6_test_fn(0x12345678u, 0u, 2u);
    U r_sad = armv6_test_fn(0x0010FFFEu, 0x00200005u, 3u);
    U r_usd = armv6_test_fn(0x10203040u, 0x12183540u, 4u);

    U ok = (r_rev == 0x78563412u &&
            r_pkh == 0x22221111u &&
            r_uxt == 0x00340078u &&
            r_sad == 0x00300003u &&
            r_usd == 0x0000000Fu) ? 1u : 0u;

    out(L"[ARMV6_PROBE_RESULT]");
    nl();
    out(L"rev="); hex32(r_rev); nl();
    out(L"pkhbt="); hex32(r_pkh); nl();
    out(L"uxtb16="); hex32(r_uxt); nl();
    out(L"sadd16="); hex32(r_sad); nl();
    out(L"usad8="); hex32(r_usd); nl();
    field(L"armv6_simd_ok=", ok);
    nl();
    return ok;
}

static U run_all(void) {
    used = 0u;
    overflow = 0u;
    offset = 0u;
    startupDir[0] = 0;
    regOpen = 0;
    regQuery = 0;
    regEnumVal = 0;
    regEnumKey = 0;
    regClose = 0;

    U h = create_report();
    if (h == BAD) return 0u;

    U core = GetModuleHandleW(L"coredll.dll");
    if (core) {
        regOpen = (FnRegOpen)GetProcAddressW(core, L"RegOpenKeyExW");
        regQuery = (FnRegQuery)GetProcAddressW(core, L"RegQueryValueExW");
        regEnumVal = (FnRegEnumVal)GetProcAddressW(core, L"RegEnumValueW");
        regEnumKey = (FnRegEnumKey)GetProcAddressW(core, L"RegEnumKeyExW");
        regClose = (FnRegClose)GetProcAddressW(core, L"RegCloseKey");
    }

    put(0xFEFFu);
    out(L"BT96 READONLY PROBE 1 | zero-write-system | autostart+touch+armv6");
    nl();
    stage1_autostart_reg();
    if (!save(h)) return 0u;

    stage2_oem_configs();
    if (!save(BAD)) return 0u;

    stage3_touch_reg();
    if (!save(BAD)) return 0u;

    /* Stage 4: Pre-ARMv6 checkpoint closed to SD before executing any ARMv6 opcode. */
    out(L"[ARMV6_PROBE_START]");
    nl();
    out(L"armv6_stage=entering_user_mode_insn_test");
    nl();
    out(L"note=if_file_ends_here_without_END_then_armv6_trapped");
    nl();
    if (!save(BAD)) return 0u;

    /* Stage 5: Execute the 5 pure-integer ARMv6 instructions. */
    U armv6_ok = stage5_armv6_probe();
    field(L"END stages=5 armv6_simd_ok=", armv6_ok);
    nl();
    return save(BAD);
}

void entry(void) {
    if (run_all()) {
        MessageBoxW(0, activePath, L"BT96 只读探针完成", 0u);
    } else {
        MessageBoxW(0, L"报告未完成。请保留已有文件，检查 SD 卡空间和写保护。", L"BT96 写入失败", 0u);
    }
}
