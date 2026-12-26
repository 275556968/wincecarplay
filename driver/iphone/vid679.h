#ifndef VID679_H
#define VID679_H

#include "../../net633/vid679_ring.h"

/* User-mode WinCE 6 ARM H.264 HW decoder + DirectDraw overlay consumer (IPSD679.EXE only).
   Strict OEM DLL load order verified in 3.7 H201.TXT (probe/h264test.c):
   1. \StaticStore\I9\BHVidRenderer.dll
   2. \StaticStore\I9\BHSurfMgr.dll
   3. \StaticStore\I9\Filters\h264decdll.dll
   Reverse teardown order: CVR_WaitComplete -> h264_dec_close -> BSM_DeInit ->
   CVR_DeleteVideoRender -> FreeLibrary(hH264) -> FreeLibrary(hBSM) -> FreeLibrary(hVR). */

#define V679_F_RING_OK      0x01u
#define V679_F_HW_INIT_OK   0x02u
#define V679_F_HDR_OK       0x04u
#define V679_F_RENDERED     0x08u
#define V679_F_TEARDOWN_OK  0x10u

typedef struct {
    U field0;
    U width;
    U height;
    const B *inBuf;
    U inLen;
    void *outSurf;
} H264DecParam679;
_Static_assert(sizeof(H264DecParam679) == 24, "H264DecParam679 ABI");

typedef struct {
    int l, t, r, b;
} Rect679;

typedef U (*VidLoadLibFn)(const C *);
typedef U (*VidFreeLibFn)(U);

typedef int (*FnCvrCreate)(void **, U);
typedef int (*FnCvrDelete)(void *);
typedef int (*FnCvrSetFmt)(void *, U, U, U, const Rect679 *, U *, U *);
typedef int (*FnCvrSetDisp)(void *, U, U, U);
typedef int (*FnCvrSetDst)(void *, U, U, U, U);
typedef int (*FnCvrSetLayer)(void *, U, U, U);
typedef int (*FnCvrWait)(void *);

typedef int (*FnBsmInit)(void *);
typedef int (*FnBsmDeInit)(void);
typedef int (*FnBsmOut)(void *, U);

typedef void *(*FnH264Open)(U, U, U);
typedef int (*FnH264Hdr)(void *, H264DecParam679 *);
typedef int (*FnH264Proc)(void *, H264DecParam679 *);
typedef int (*FnH264Close)(void *);

typedef struct {
    U map;
    VidRing679 *ring;
    U hVR, hBSM, hH264;
    void *vr;
    void *dec;
    VidLoadLibFn loadLib;
    VidFreeLibFn freeLib;
    FnCvrCreate cvrCreate;
    FnCvrDelete cvrDelete;
    FnCvrSetFmt cvrSetFmt;
    FnCvrSetDisp cvrSetDisp;
    FnCvrSetDst cvrSetDst;
    FnCvrSetLayer cvrSetLayer;
    FnCvrWait cvrWait;
    FnBsmInit bsmInit;
    FnBsmDeInit bsmDeInit;
    FnBsmOut bsmOut;
    FnH264Open h264Open;
    FnH264Hdr h264Hdr;
    FnH264Proc h264Proc;
    FnH264Close h264Close;

    U hwTried;
    U hwOk;
    U hwFailed;
    U hdrOk;
    U tornDown;

    U flags;
    U ringOk;
    U pushed;
    U dropFull;
    U dropBig;
    U badNal;
    U hwInit;
    U initErr;
    U width;
    U height;
    U decOk;
    U decErr;
    U renOk;
    U renErr;
    U waitIdr;
    U maxDecMs;
    U maxRenMs;
} Vid679State;

static Vid679State vid679;
static B vid679Frame[VID679_SLOT_CAP];

static int vid679_active(void) {
    return vid679.renOk != 0u;
}

static void vid679_reset(void) {
    vid679_wipe_mem(&vid679, sizeof(vid679));
    vid679_wipe_mem(vid679Frame, sizeof(vid679Frame));
}

static int vid679_open_ring(void) {
    vid679_reset();
    vid679.map = CreateFileMappingW(BAD, 0, 4, 0, sizeof(VidRing679), VID679_MAP);
    if (!vid679.map) return 0;
    vid679.ring = (VidRing679 *)MapViewOfFile(vid679.map, 2, 0, 0, sizeof(VidRing679));
    if (!vid679.ring) {
        CloseHandle(vid679.map);
        vid679.map = 0;
        return 0;
    }
    vid679_wipe_mem(vid679.ring, sizeof(VidRing679));
    vid679.ring->magic = VID679_MAGIC;
    vid679_barrier();
    vid679.ringOk = 1u;
    vid679.flags |= V679_F_RING_OK;
    return 1;
}

static void vid679_teardown_hw(void) {
    if (vid679.vr && vid679.cvrWait) vid679.cvrWait(vid679.vr);
    if (vid679.dec && vid679.h264Close) {
        vid679.h264Close(vid679.dec);
        vid679.dec = 0;
    }
    if (vid679.bsmDeInit && vid679.hwOk) {
        vid679.bsmDeInit();
    }
    if (vid679.vr && vid679.cvrDelete) {
        vid679.cvrDelete(vid679.vr);
        vid679.vr = 0;
    }
    if (vid679.freeLib) {
        if (vid679.hH264) { vid679.freeLib(vid679.hH264); vid679.hH264 = 0; }
        if (vid679.hBSM)  { vid679.freeLib(vid679.hBSM);  vid679.hBSM = 0; }
        if (vid679.hVR)   { vid679.freeLib(vid679.hVR);   vid679.hVR = 0; }
    }
    vid679.hwOk = 0;
    vid679.hdrOk = 0;
}

static int vid679_init_hw(U hwnd) {
    int rc;
    if (vid679.hwOk) return 1;
    if (vid679.hwFailed) return 0;
    vid679.hwTried = 1u;

    vid679.loadLib = (VidLoadLibFn)find(L"LoadLibraryW");
    vid679.freeLib = (VidFreeLibFn)find(L"FreeLibrary");
    if (!vid679.loadLib || !vid679.freeLib) { vid679.initErr = 1u; goto fail; }

    vid679.hVR = vid679.loadLib(L"\\StaticStore\\I9\\BHVidRenderer.dll");
    if (!vid679.hVR) { vid679.initErr = 2u; goto fail; }
    vid679.cvrCreate   = (FnCvrCreate)GetProcAddressW(vid679.hVR, L"CVR_CreateVideoRender");
    vid679.cvrDelete   = (FnCvrDelete)GetProcAddressW(vid679.hVR, L"CVR_DeleteVideoRender");
    vid679.cvrSetFmt   = (FnCvrSetFmt)GetProcAddressW(vid679.hVR, L"CVR_SetVideoFormat");
    vid679.cvrSetDisp  = (FnCvrSetDisp)GetProcAddressW(vid679.hVR, L"CVR_SetDisplayMode");
    vid679.cvrSetDst   = (FnCvrSetDst)GetProcAddressW(vid679.hVR, L"CVR_SetDstRect");
    vid679.cvrSetLayer = (FnCvrSetLayer)GetProcAddressW(vid679.hVR, L"CVR_SetRenderLayer");
    vid679.cvrWait     = (FnCvrWait)GetProcAddressW(vid679.hVR, L"CVR_WaitComplete");
    if (!vid679.cvrCreate || !vid679.cvrDelete || !vid679.cvrSetFmt || !vid679.cvrSetDisp ||
        !vid679.cvrSetDst || !vid679.cvrSetLayer || !vid679.cvrWait) {
        vid679.initErr = 3u; goto fail;
    }

    vid679.hBSM = vid679.loadLib(L"\\StaticStore\\I9\\BHSurfMgr.dll");
    if (!vid679.hBSM) { vid679.initErr = 4u; goto fail; }
    vid679.bsmInit   = (FnBsmInit)GetProcAddressW(vid679.hBSM, L"BSM_Init");
    vid679.bsmDeInit = (FnBsmDeInit)GetProcAddressW(vid679.hBSM, L"BSM_DeInit");
    vid679.bsmOut    = (FnBsmOut)GetProcAddressW(vid679.hBSM, L"BSM_OutputSurf");
    if (!vid679.bsmInit || !vid679.bsmDeInit || !vid679.bsmOut) {
        vid679.initErr = 5u; goto fail;
    }

    vid679.hH264 = vid679.loadLib(L"\\StaticStore\\I9\\Filters\\h264decdll.dll");
    if (!vid679.hH264) { vid679.initErr = 6u; goto fail; }
    vid679.h264Open  = (FnH264Open)GetProcAddressW(vid679.hH264, L"h264_dec_open");
    vid679.h264Hdr   = (FnH264Hdr)GetProcAddressW(vid679.hH264, L"h264_dec_header");
    vid679.h264Proc  = (FnH264Proc)GetProcAddressW(vid679.hH264, L"h264_dec_process");
    vid679.h264Close = (FnH264Close)GetProcAddressW(vid679.hH264, L"h264_dec_close");
    if (!vid679.h264Open || !vid679.h264Hdr || !vid679.h264Proc || !vid679.h264Close) {
        vid679.initErr = 7u; goto fail;
    }

    rc = vid679.cvrCreate(&vid679.vr, hwnd);
    if (rc != 0 || !vid679.vr) { vid679.initErr = 8u; goto fail; }

    rc = vid679.bsmInit(vid679.vr);
    if (rc != 0) { vid679.initErr = 9u; goto fail; }

    vid679.dec = vid679.h264Open(0u, 0u, 1u);
    if (!vid679.dec) {
        vid679.bsmDeInit();
        vid679.initErr = 10u;
        goto fail;
    }

    vid679.hwOk = 1u;
    vid679.hwInit = 1u;
    vid679.flags |= V679_F_HW_INIT_OK;
    return 1;

fail:
    vid679.hwFailed = 1u;
    vid679_teardown_hw();
    return 0;
}

static void vid679_decode_frame(U hwnd, const B *buf, U len, U flags) {
    U is_idr = (flags & VID679_SLOT_IDR) != 0u;
    if (!vid679.hdrOk && !is_idr) {
        vid679.waitIdr++;
        return;
    }
    if (!vid679.hwOk) {
        if (!vid679_init_hw(hwnd)) return;
    }
    if (!vid679.hdrOk) {
        H264DecParam679 hp;
        hp.field0 = 0; hp.width = 0; hp.height = 0;
        hp.inBuf = buf; hp.inLen = len; hp.outSurf = 0;
        int hrc = vid679.h264Hdr(vid679.dec, &hp);
        if (hrc != 0 || hp.width == 0u || hp.height == 0u) {
            vid679.decErr++;
            return;
        }
        vid679.width = hp.width;
        vid679.height = hp.height;
        Rect679 src = { 0, 0, (int)hp.width, (int)hp.height };
        U yStride = hp.width;
        U uvStride = hp.width / 2u;
        if (vid679.cvrSetFmt(vid679.vr, 1u, hp.width, hp.height, &src, &yStride, &uvStride) != 0) {
            vid679.initErr = 11u;
            vid679.hwFailed = 1u;
            vid679_teardown_hw();
            return;
        }
        vid679.cvrSetDisp(vid679.vr, 0u, 0u, 0u);
        vid679.cvrSetDst(vid679.vr, 0u, 0u, 0x3F800000u, 0x3F800000u);
        vid679.cvrSetLayer(vid679.vr, 0u, 0u, 0u);
        vid679.hdrOk = 1u;
        vid679.flags |= V679_F_HDR_OK;
    }

    const B *ptr = buf;
    U rem = len;
    for (U iter = 0; iter < 16u && rem > 0u; iter++) {
        H264DecParam679 dp;
        dp.field0 = 0;
        dp.width = vid679.width;
        dp.height = vid679.height;
        dp.inBuf = ptr;
        dp.inLen = rem;
        dp.outSurf = 0;

        U t0 = GetTickCount();
        int rc = vid679.h264Proc(vid679.dec, &dp);
        U dms = GetTickCount() - t0;
        if (dms > vid679.maxDecMs) vid679.maxDecMs = dms;

        if (rc == 0 || rc == -11) {
            vid679.decOk++;
            if (dp.outSurf != 0) {
                U r0 = GetTickCount();
                vid679.cvrWait(vid679.vr);
                int rrc = vid679.bsmOut(dp.outSurf, 0u);
                U rms = GetTickCount() - r0;
                if (rms > vid679.maxRenMs) vid679.maxRenMs = rms;
                if (rrc == 0) {
                    vid679.renOk++;
                    vid679.flags |= V679_F_RENDERED;
                } else {
                    vid679.renErr++;
                }
            }
            if (dp.inLen == 0u || dp.inLen > rem) break;
            ptr += dp.inLen;
            rem -= dp.inLen;
            if (rc == 0 && rem == 0u) break;
        } else {
            vid679.decErr++;
            break;
        }
    }
}

static void vid679_poll(U hwnd) {
    VidRing679 *r = vid679.ring;
    if (!r || r->magic != VID679_MAGIC || r->stop_flag) return;
    for (U n = 0; n < 2u; n++) {
        U rd = r->rd_seq;
        U wr = r->wr_seq;
        if (rd == wr) break;
        vid679_barrier();
        VidSlot679 *sl = &r->slot[rd & (VID679_SLOTS - 1u)];
        U flen = sl->len;
        U fflags = sl->flags;
        if (flen > 0u && flen <= VID679_SLOT_CAP) {
            for (U i = 0; i < flen; i++) vid679Frame[i] = sl->data[i];
        } else {
            flen = 0u;
        }
        vid679_barrier();
        r->rd_seq = rd + 1u;
        if (flen > 0u) {
            vid679_decode_frame(hwnd, vid679Frame, flen, fflags);
        }
    }
}

static void vid679_teardown(void) {
    if (vid679.tornDown) return;
    vid679.tornDown = 1u;
    if (vid679.ring) {
        vid679.ring->stop_flag = 1u;
        vid679_barrier();
        vid679.pushed   = vid679.ring->pushed;
        vid679.dropFull = vid679.ring->dropped_full;
        vid679.dropBig  = vid679.ring->dropped_big;
        vid679.badNal   = vid679.ring->bad_nal;
    }
    vid679_teardown_hw();
    vid679_wipe_mem(vid679Frame, sizeof(vid679Frame));
    if (vid679.ring) {
        vid679_wipe_payloads(vid679.ring);
        UnmapViewOfFile(vid679.ring);
        vid679.ring = 0;
    }
    if (vid679.map) {
        CloseHandle(vid679.map);
        vid679.map = 0;
    }
    vid679.flags |= V679_F_TEARDOWN_OK;
}

static void vid679_report(void) {
    field(L"lwV679Flags=",    vid679.flags);
    field(L" lwV679RingOk=",  vid679.ringOk);
    field(L" lwV679Pushed=",  vid679.pushed);
    field(L" lwV679DropFull=",vid679.dropFull);
    field(L" lwV679DropBig=", vid679.dropBig);
    field(L" lwV679BadNal=",  vid679.badNal);
    field(L" lwV679HwInit=",  vid679.hwInit);
    field(L" lwV679InitErr=", vid679.initErr);
    field(L" lwV679HdrOk=",   (vid679.flags & V679_F_HDR_OK) ? 1u : 0u);
    add(L"\r\n");
    field(L"lwV679Width=",    vid679.width);
    field(L" lwV679Height=",  vid679.height);
    field(L" lwV679DecOk=",   vid679.decOk);
    field(L" lwV679DecErr=",  vid679.decErr);
    field(L" lwV679RenOk=",   vid679.renOk);
    field(L" lwV679RenErr=",  vid679.renErr);
    field(L" lwV679WaitIdr=", vid679.waitIdr);
    field(L" lwV679MaxDecMs=",vid679.maxDecMs);
    field(L" lwV679MaxRenMs=",vid679.maxRenMs);
    add(L"\r\n");
}

#endif
