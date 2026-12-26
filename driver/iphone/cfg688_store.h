#ifndef CFG688_STORE_H
#define CFG688_STORE_H

/* Persistent scalar settings store for CEProbe 6.88 SD.
   Stored at \Storage Card\CEProbe\CFG688.DAT (64 bytes, checksummed, atomic rename).
   Zero keys, zero device IDs, zero pairing data. User-mode helper ONLY. */

#define CFG688_PATH     USB L"CFG688.DAT"
#define CFG688_TMP_PATH USB L"CFG688.TMP"
#define CFG688_MAGIC    0x43464738u
#define CFG688_VERSION  1u

typedef struct {
    U magic;
    U version;
    U videoResMode;   /* 0=800x480, 1=640x384 (default), 2=480x288 */
    U audioProfile;   /* 0=CCPA wired PCM (default), 1=compat 48kHz 0xC3FC */
    U nightMode;      /* 0 or 1 */
    U audioEnabled;   /* 0 or 1 */
    U skipDeblock;    /* 0 or 1 */
    U usbReadSize;    /* 8192, 16384, or 32768 */
    U permanentMode;  /* 0 or 1 */
    U asyncDecode;    /* 0 or 1 */
    U reserved[5];
    U crc;            /* FNV-1a over first 60 bytes */
} Cfg688Disk;
_Static_assert(sizeof(Cfg688Disk) == 64u, "CFG688.DAT layout");

static U cfg688Loaded, cfg688Saved;
#ifdef NEXT696
static U cfg696MigratedBt;
#endif

static U cfg688_fnv1a(const void *data, U len) {
    const B *p = (const B *)data;
    U h = 2166136261u;
    for (U i = 0u; i < len; i++) {
        h ^= (U)p[i];
        h *= 16777619u;
    }
    return h;
}

static int cfg688_valid(const Cfg688Disk *d) {
    if (!d || d->magic != CFG688_MAGIC || d->version != CFG688_VERSION) return 0;
#ifdef NEXT696
    if (d->videoResMode > 3u || d->audioProfile > 1u || d->reserved[0] > 1u ||
        d->reserved[1] > 1u || d->reserved[2] > 1u) return 0;
#elif defined(NEXT695)
    if (d->videoResMode > 3u || d->audioProfile > 1u || d->reserved[0] > 1u || d->reserved[1] > 1u) return 0;
#elif defined(NEXT693)
    if (d->videoResMode > 3u || d->audioProfile > 1u || d->reserved[0] > 1u) return 0;
#else
    if (d->videoResMode > 2u || d->audioProfile > 1u) return 0;
#endif
    if (d->nightMode > 1u || d->audioEnabled > 1u || d->skipDeblock > 1u) return 0;
    if (d->permanentMode > 1u || d->asyncDecode > 1u) return 0;
    if (d->usbReadSize != 8192u && d->usbReadSize != 16384u && d->usbReadSize != 32768u) return 0;
    return cfg688_fnv1a(d, (U)(sizeof(*d) - 4u)) == d->crc;
}

static int cfg688_load(Settings683 *s) {
    Cfg688Disk d;
    U f, n = 0u;
    if (!s) return 0;
    f = CreateFileW(CFG688_PATH, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    if (f == BAD) return 0;
    U ok = ReadFile(f, &d, (U)sizeof(d), &n, 0);
    CloseHandle(f);
    if (!ok || n != (U)sizeof(d) || !cfg688_valid(&d)) return 0;
    s->videoResMode  = d.videoResMode;
#ifdef NEXT696
    /* 6.96: one-time migration to Bluetooth Audio Profile B (user choice),
       then honor explicit user toggles once reserved[2] == 1. */
    if (d.reserved[2] == 0u) {
        s->audioProfile = 1u;
        cfg696MigratedBt = 1u;
    } else {
        s->audioProfile = d.audioProfile;
    }
#else
    s->audioProfile  = d.audioProfile;
#endif
    s->nightMode     = d.nightMode;
    s->audioEnabled  = d.audioEnabled;
    s->skipDeblock   = d.skipDeblock;
#ifdef NEXT692
    /* 6.92: clamp legacy 32 KB (WinCE EHCI tail-drop bug) safely down to 16 KB. */
    s->usbReadSize   = (d.usbReadSize == 8192u) ? 8192u : 16384u;
#else
    s->usbReadSize   = d.usbReadSize;
#endif
    s->permanentMode = d.permanentMode;
#ifdef NEXT695
    /* 6.95: lock single-core sync decode (prevents QH09 priority-252 worker starvation). */
    s->asyncDecode   = 0u;
#else
    s->asyncDecode   = d.asyncDecode;
#endif
#ifdef NEXT693
    s->autoStartZero = d.reserved[0] ? 1u : 0u;
#endif
#ifdef NEXT695
    /* Backward compatible: reserved[1]==0 in legacy 6.94 CFG688.DAT means standbyMode ON (1). */
    s->standbyMode   = d.reserved[1] ? 0u : 1u;
#endif
    cfg688Loaded = 1u;
    return 1;
}

static int cfg688_save(const Settings683 *s) {
    Cfg688Disk d;
    U lib, f, n = 0u;
    int (*delFn)(const C *);
    int (*movFn)(const C *, const C *);
    if (!s) return 0;
    vid680_wipe_mem(&d, sizeof(d));
    d.magic         = CFG688_MAGIC;
    d.version       = CFG688_VERSION;
#ifdef NEXT693
    d.videoResMode  = s->videoResMode <= 3u ? s->videoResMode : 1u;
#else
    d.videoResMode  = s->videoResMode <= 2u ? s->videoResMode : 1u;
#endif
    d.audioProfile  = s->audioProfile <= 1u ? s->audioProfile : 0u;
    d.nightMode     = s->nightMode ? 1u : 0u;
    d.audioEnabled  = s->audioEnabled ? 1u : 0u;
    d.skipDeblock   = s->skipDeblock ? 1u : 0u;
#ifdef NEXT692
    d.usbReadSize   = (s->usbReadSize == 8192u) ? 8192u : 16384u;
#elif defined(NEXT691)
    d.usbReadSize   = (s->usbReadSize == 8192u || s->usbReadSize == 16384u || s->usbReadSize == 32768u)
                      ? s->usbReadSize : 32768u;
#else
    d.usbReadSize   = (s->usbReadSize == 8192u || s->usbReadSize == 16384u || s->usbReadSize == 32768u)
                      ? s->usbReadSize : 8192u;
#endif
    d.permanentMode = s->permanentMode ? 1u : 0u;
#ifdef NEXT695
    d.asyncDecode   = 0u;
#else
    d.asyncDecode   = s->asyncDecode ? 1u : 0u;
#endif
#ifdef NEXT693
    d.reserved[0]   = s->autoStartZero ? 1u : 0u;
#endif
#ifdef NEXT695
    d.reserved[1]   = s->standbyMode ? 0u : 1u;
#endif
#ifdef NEXT696
    d.reserved[2]   = 1u;
#endif
    d.crc           = cfg688_fnv1a(&d, (U)(sizeof(d) - 4u));

    lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) return 0;
    delFn = (int (*)(const C *))GetProcAddressW(lib, L"DeleteFileW");
    movFn = (int (*)(const C *, const C *))GetProcAddressW(lib, L"MoveFileW");
    if (!delFn || !movFn) return 0;

    f = CreateFileW(CFG688_TMP_PATH, 0x40000000u, 0, 0, 2u, 0x80u, 0);
    if (f == BAD) return 0;
    U ok = WriteFile(f, &d, (U)sizeof(d), &n, 0) && n == (U)sizeof(d);
    if (!CloseHandle(f) || !ok) {
        (void)delFn(CFG688_TMP_PATH);
        return 0;
    }
    (void)delFn(CFG688_PATH);
    if (!movFn(CFG688_TMP_PATH, CFG688_PATH)) {
        (void)delFn(CFG688_TMP_PATH);
        return 0;
    }
    cfg688Saved = 1u;
    return 1;
}

#endif
