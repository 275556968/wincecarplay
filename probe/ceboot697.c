/* CEBOOT697.EXE: tiny ARMv4T WinCE 6 HKLM\init bootstrapper for CEProbe 6.97 SD.
 *
 * Deployed strictly to \iNAND\CEBOOT697.EXE (never touches \StaticStore\I9\).
 * 1. Immediately calls SignalStarted(110) so filesys.exe does not block boot.
 * 2. Quietly polls up to 25 s (50 * 500 ms) for \Storage Card\CEProbe\IPNCM697.EXE
 *    and \Storage Card\CEProbe\CP10.ID. Exits silently with zero popups if SD is absent.
 * 3. Waits up to 6 s (12 * 500 ms) for Roadrover Manager ("MAGR") to appear, then
 *    sleeps 800 ms so OEM UI settles before launching IPNCM697.EXE in silent standby.
 */
typedef unsigned int U;
typedef unsigned short C;

#define BAD 0xffffffffu
#define BOOT_INIT_SEQ 110u

typedef struct { U process, thread, pid, tid; } BootProc;
typedef void (*FnSignalStarted)(U);
typedef U (*FnFindWindowW)(const C *, const C *);
typedef void (*FnSleep)(U);
typedef U (*FnCreateProcessW)(const C *, C *, void *, void *, U, U, void *, C *, void *, BootProc *);

extern U GetModuleHandleW(const C *);
extern void *GetProcAddressW(U, const C *);
extern U CreateFileW(const C *, U, U, void *, U, U, U);
extern U CloseHandle(U);

static int file_readable(const C *path) {
    U h = CreateFileW(path, 0x80000000u, 3u, 0, 3u, 0x80u, 0);
    if (h == BAD) return 0;
    CloseHandle(h);
    return 1;
}

int entry(void) {
    static const C kExe[] = L"\\Storage Card\\CEProbe\\IPNCM697.EXE";
    static const C kMark[] = L"\\Storage Card\\CEProbe\\CP10.ID";
    U core = GetModuleHandleW(L"coredll.dll");
    FnSignalStarted sigStarted = core ? (FnSignalStarted)GetProcAddressW(core, L"SignalStarted") : 0;
    FnFindWindowW findWnd = core ? (FnFindWindowW)GetProcAddressW(core, L"FindWindowW") : 0;
    FnSleep sleepFn = core ? (FnSleep)GetProcAddressW(core, L"Sleep") : 0;
    FnCreateProcessW createProc = core ? (FnCreateProcessW)GetProcAddressW(core, L"CreateProcessW") : 0;
    U i;
    int ready = 0;

    if (sigStarted) sigStarted(BOOT_INIT_SEQ);
    if (!sleepFn || !createProc) return 0;

    for (i = 0u; i < 50u; i++) {
        if (file_readable(kExe) && file_readable(kMark)) {
            ready = 1;
            break;
        }
        sleepFn(500u);
    }
    if (!ready) return 0;

    if (findWnd) {
        for (i = 0u; i < 12u; i++) {
            if (findWnd(L"Roadrover Manager", L"MAGR")) break;
            sleepFn(500u);
        }
    }
    sleepFn(800u);

    BootProc pi;
    pi.process = pi.thread = pi.pid = pi.tid = 0u;
    if (createProc(kExe, 0, 0, 0, 0, 0, 0, 0, 0, &pi)) {
        if (pi.thread) CloseHandle(pi.thread);
        if (pi.process) CloseHandle(pi.process);
    }
    return 0;
}
