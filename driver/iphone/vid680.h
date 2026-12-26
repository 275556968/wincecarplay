#ifndef VID680_H
#define VID680_H

/* User-mode WinCE 6 ARM hybrid H.264 decode + hardware DirectDraw overlay consumer for 6.80.
   Runs ONLY inside IPSD680.EXE (never inside device.exe / IPUSB680.DLL).

   Auto-routing on first IDR (and on sps_gen change):
   - Baseline Profile (profile_idc == 66) + CAVLC (entropy_coding_mode_flag == 0):
     Uses RoadRover I9 MVED1 hardware decode (BHVidRenderer + BHSurfMgr + h264decdll,
     Mode-1 zero-copy with Mode-2 I420 fallback, exact rc == -11 drain loop matching H201.TXT).
     Falls back seamlessly to SW edge264 + BHVidRenderer overlay if HW open/header fails.
   - Main / High Profile (e.g. real iPhone CarPlay High@L3.1, profile_idc == 100, CABAC == 1):
     Real extracted h264decdll.dll skips High Profile SPS fields (misreads 800x480 as 16x3200)
     and hard-rejects CABAC PPS (rc=0x11). Routes directly to single-threaded tvlabs/edge264
     (BSD-3-Clause, max_level=31, n_threads=1) + BHVidRenderer.dll hardware DirectDraw I420
     overlay (never loads BHSurfMgr.dll or h264decdll.dll). */

#include "../../net633/vid680_ring.h"
#include "edge264.h"

extern U CreateFileMappingW(U, void *, U, U, U, const C *);
extern void *MapViewOfFile(U, U, U, U, U);
extern U UnmapViewOfFile(void *);
extern U CloseHandle(U);
extern void *edge264_wince_aligned_alloc(size_t alignment, size_t size);
extern void edge264_wince_free(void *ptr);

typedef U (*Vid680LoadLibFn)(const C *);
typedef U (*Vid680FreeLibFn)(U);

typedef struct { int l, t, r, b; } Rect680;
typedef struct {
    U field0;
    U width;
    U height;
    const B *inBuf;
    U inLen;
    void *outSurf;
} H264DecParam680;
_Static_assert(sizeof(Rect680) == 16 && sizeof(H264DecParam680) == 24, "6.80 OEM ABI");

typedef int (*FnCvrCreate680)(void **outVR, U hwnd);
typedef void (*FnCvrDelete680)(void *vr);
typedef int (*FnCvrSetFmt680)(void *vr, U fmt, U w, U h, const Rect680 *src, U *ioY, U *ioUV);
typedef int (*FnCvrSetDisp680)(void *vr, U a1, U a2, U mode);
typedef int (*FnCvrSetDst680)(void *vr, U lF, U tF, U rF, U bF);
typedef int (*FnCvrSetLayer680)(void *vr, U layer, U alphaLo, U alphaHi);
typedef int (*FnCvrWait680)(void *vr);
typedef int (*FnCvrCreateSurf680)(void *vr, void **outSurf, U count);
typedef int (*FnCvrDestroySurf680)(void *vr, void *surf);
typedef int (*FnCvrLockSurf680)(void *vr, void *surf);
typedef int (*FnCvrUnlockSurf680)(void *vr, void *surf);
typedef int (*FnCvrRender680)(void *vr, void *surf, U flags);

typedef int (*FnBsmInit680)(void *vr);
typedef void (*FnBsmDeInit680)(void);
typedef int (*FnBsmOut680)(void *surfDesc, U flags);

typedef void *(*FnH264Open680)(U arg0, U arg1, U useSurfMgr);
typedef int (*FnH264Hdr680)(void *ctx, H264DecParam680 *p);
typedef int (*FnH264Proc680)(void *ctx, H264DecParam680 *p);
typedef int (*FnH264SurfLock680)(void *ctx, U arg1, U lockFlags, U outPlanes[3]);
typedef int (*FnH264SurfUnlock680)(void *ctx);
typedef void (*FnH264Close680)(void *ctx);

enum {
    V680_F_RING_OK      = 1u << 0,
    V680_F_HW_INIT_OK   = 1u << 1,
    V680_F_HDR_OK       = 1u << 2,
    V680_F_RENDERED     = 1u << 3,
    V680_F_TEARDOWN_OK  = 1u << 4,
    V680_F_FB_USED      = 1u << 5,
    V680_F_FB_MODE      = 1u << 6,
    V680_F_REHEADER     = 1u << 7,
    V680_F_SW_MODE      = 1u << 8
};

static B vid680Frame[VID680_SLOT_CAP];

static struct {
    U map;
    VidRing680 *ring;
    U tornDown;

    U hVR, hBSM, hH264;
    void *vr, *dec, *fbSurf;
#ifdef NEXT696
    void *fbSurf2_696;
    U fbIdx696, fbPending696;
#ifdef NEXT697
    U cost697[5]; /* lock, copy+unlock, wait, submit, dual frames */
#endif
#endif
    Edge264Decoder *swDec;
    U bsmInited, vrOk, hwOk, hwTried, hwFailed, swMode, hdrOk, fbMode, fbReady;
    U lastSpsGen;

    Vid680LoadLibFn loadLib;
    Vid680FreeLibFn freeLib;
    FnCvrCreate680 cvrCreate;
    FnCvrDelete680 cvrDelete;
    FnCvrSetFmt680 cvrSetFmt;
    FnCvrSetDisp680 cvrSetDisp;
    FnCvrSetDst680 cvrSetDst;
    FnCvrSetLayer680 cvrSetLayer;
    FnCvrWait680 cvrWait;
    FnCvrCreateSurf680 cvrCreateSurf;
    FnCvrDestroySurf680 cvrDestroySurf;
    FnCvrLockSurf680 cvrLockSurf;
    FnCvrUnlockSurf680 cvrUnlockSurf;
    FnCvrRender680 cvrRender;
    FnBsmInit680 bsmInit;
    FnBsmDeInit680 bsmDeInit;
    FnBsmOut680 bsmOut;
    FnH264Open680 h264Open;
    FnH264Hdr680 h264Hdr;
    FnH264Proc680 h264Proc;
    FnH264SurfLock680 h264SurfLock;
    FnH264SurfUnlock680 h264SurfUnlock;
    FnH264Close680 h264Close;

    U flags, ringOk, pushed, dropFull, dropBig, badNal;
    U hwInit, initErr, hdrErr;
    U width, height, yStride, uvStride;
    U decOk, decErr, renOk, renErr, fbRenOk, nullSurf, drainCnt;
    U waitIdr, lastProcErr, maxDecMs, maxRenMs;
} vid680;

static void vid680_fast_copy(B *dst, const B *src, U n) {
    if ((((U)(uintptr_t)dst | (U)(uintptr_t)src) & 3u) == 0u) {
        U w = n >> 2;
        U *dw = (U *)dst;
        const U *sw = (const U *)src;
#if defined(NEXT692) && defined(__arm__) && !defined(__thumb__)
        while (w >= 8u) {
            __asm__ __volatile__(
                "ldmia %1!, {r2-r9}\n\t"
                "stmia %0!, {r2-r9}"
                : "+r"(dw), "+r"(sw)
                : : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "memory");
            w -= 8u;
        }
#elif defined(NEXT687)
        while (w >= 8u) {
            U v0 = sw[0], v1 = sw[1], v2 = sw[2], v3 = sw[3];
            U v4 = sw[4], v5 = sw[5], v6 = sw[6], v7 = sw[7];
            dw[0] = v0; dw[1] = v1; dw[2] = v2; dw[3] = v3;
            dw[4] = v4; dw[5] = v5; dw[6] = v6; dw[7] = v7;
            dw += 8; sw += 8; w -= 8u;
        }
#endif
        while (w--) *dw++ = *sw++;
        dst = (B *)dw;
        src = (const B *)sw;
        n &= 3u;
    }
    while (n--) *dst++ = *src++;
}

static U vid680_encode_rc(int rc) {
    if (rc == 0) return 0u;
    if (rc < 0) return 1000u + (U)(-rc);
    return (U)rc;
}

static int vid680_has_fb_exports(void) {
    return vid680.cvrCreateSurf && vid680.cvrDestroySurf &&
           vid680.cvrLockSurf && vid680.cvrUnlockSurf &&
           vid680.cvrRender && vid680.h264SurfLock && vid680.h264SurfUnlock;
}

static int vid680_has_cvr_fb(void) {
    return vid680.cvrCreateSurf && vid680.cvrDestroySurf &&
           vid680.cvrLockSurf && vid680.cvrUnlockSurf && vid680.cvrRender;
}

#ifdef NEXT681
static U vid681Origin, vid681Scene, vid681Config;
static void vid681_cost(U decode,U elapsed) {
    if(!vid680.ring)return;
    Touch681 *t=&vid680.ring->input681;
    if(decode) { M681(t,DecN)++; M681(t,DecSum)+=elapsed; }
    else { M681(t,RenN)++; M681(t,RenSum)+=elapsed; }
}
#endif
static int vid680_active(void) {
    return (vid680.flags & V680_F_RENDERED) != 0u && !vid680.tornDown;
}

static void *vid680_e264_alloc(void *ctx, size_t size, size_t align,
                               const Edge264Format *fmt, void **alloc_ref) {
    void *p;
    (void)ctx;
    (void)fmt;
    p = edge264_wince_aligned_alloc(align, size);
    if (alloc_ref) *alloc_ref = p;
    return p;
}

static void vid680_e264_free(void *ctx, void *ptr, void *alloc_ref) {
    (void)ctx;
    (void)alloc_ref;
    edge264_wince_free(ptr);
}

/* Tiny Annex-B NAL iterator (handles 00 00 01 and 00 00 00 01 with zero alignment assumptions). */
static int vid680_find_sc(const B *buf, U len, U from, U *sc_pos, U *sc_len) {
    U i;
    for (i = from; i + 3u <= len; i++) {
        if (buf[i] == 0u && buf[i + 1u] == 0u) {
            if (buf[i + 2u] == 1u) {
                *sc_pos = i;
                *sc_len = 3u;
                return 1;
            }
            if (i + 4u <= len && buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
                *sc_pos = i;
                *sc_len = 4u;
                return 1;
            }
        }
    }
    return 0;
}

static int vid680_next_nal(const B *buf, U len, U *cursor, const B **nal_ptr, U *nal_len) {
    U sc0 = 0, sl0 = 0, start, sc1 = 0, sl1 = 0, end;
    while (*cursor < len) {
        if (!vid680_find_sc(buf, len, *cursor, &sc0, &sl0)) return 0;
        start = sc0 + sl0;
        if (vid680_find_sc(buf, len, start, &sc1, &sl1)) {
            end = sc1;
            *cursor = sc1;
        } else {
            end = len;
            *cursor = len;
        }
        while (end > start && buf[end - 1u] == 0u) end--;
        if (end > start) {
            *nal_ptr = buf + start;
            *nal_len = end - start;
            return 1;
        }
    }
    return 0;
}

typedef struct {
    const B *data;
    U len;
    U pos;
    U zeros;
    U bit;
    U cur;
    U ok;
} Br680;

static U br680_bit(Br680 *b) {
    if (!b->ok) return 0u;
    if (b->bit == 0u) {
        while (1) {
            B v;
            if (b->pos >= b->len) { b->ok = 0u; return 0u; }
            v = b->data[b->pos++];
            if (b->zeros >= 2u && v == 3u) {
                b->zeros = 0u;
                continue;
            }
            b->zeros = (v == 0u) ? (b->zeros + 1u) : 0u;
            b->cur = v;
            b->bit = 8u;
            break;
        }
    }
    b->bit--;
    return (b->cur >> b->bit) & 1u;
}

static void br680_skip_ue(Br680 *b) {
    U lz = 0u, k;
    while (b->ok && br680_bit(b) == 0u) {
        if (++lz > 24u) { b->ok = 0u; return; }
    }
    for (k = 0u; k < lz && b->ok; k++) (void)br680_bit(b);
}

static void vid680_scan_profile(const B *buf, U len, U *out_profile, U *out_cabac) {
    U cur = 0u;
    const B *nal = 0;
    U nlen = 0u;
    *out_profile = 0u;
    *out_cabac = 0u;
    while (vid680_next_nal(buf, len, &cur, &nal, &nlen)) {
        U nt = nal[0] & 0x1fu;
        if (nt == 7u && nlen >= 2u && *out_profile == 0u) {
            *out_profile = nal[1];
        } else if (nt == 8u && nlen >= 2u) {
            Br680 br;
            U flag;
            br.data = nal + 1u;
            br.len = nlen - 1u;
            br.pos = 0u; br.zeros = 0u; br.bit = 0u; br.cur = 0u; br.ok = 1u;
            br680_skip_ue(&br); /* pic_parameter_set_id */
            br680_skip_ue(&br); /* seq_parameter_set_id */
            flag = br680_bit(&br); /* entropy_coding_mode_flag */
            if (br.ok) *out_cabac = flag;
        }
    }
}

static int vid680_open_ring(void) {
    vid680_wipe_mem(&vid680, sizeof(vid680));
    vid680.map = CreateFileMappingW(BAD, 0, 4u, 0, sizeof(VidRing680), VID680_MAP);
    if (!vid680.map) return 0;
    vid680.ring = (VidRing680 *)MapViewOfFile(vid680.map, 2u, 0, 0, sizeof(VidRing680));
    if (!vid680.ring) {
        CloseHandle(vid680.map);
        vid680.map = 0;
        return 0;
    }
    vid680_wipe_mem(vid680.ring, sizeof(VidRing680));
#ifdef NEXT681
    vid681Scene=vid681Config=0;
    vid680.ring->input681.origin=vid681Origin;
    vid680.ring->input681.epoch=1u;
    vid680.ring->input681.magic=T681_MAGIC;
#endif
    vid680.ring->magic = VID680_MAGIC;
    vid680_barrier();
    vid680.ringOk = 1u;
    vid680.flags |= V680_F_RING_OK;
    return 1;
}

static void vid680_close_dec(void) {
    if (vid680.dec && vid680.h264Close) {
        vid680.h264Close(vid680.dec);
        vid680.dec = 0;
    }
}

static void vid680_close_hw_dec_libs(void) {
    vid680_close_dec();
    if (vid680.bsmInited && vid680.bsmDeInit) {
        vid680.bsmDeInit();
        vid680.bsmInited = 0;
    }
    if (vid680.hH264 && vid680.freeLib) { vid680.freeLib(vid680.hH264); vid680.hH264 = 0; }
    if (vid680.hBSM && vid680.freeLib)  { vid680.freeLib(vid680.hBSM);  vid680.hBSM = 0; }
    vid680.h264Open = 0;
    vid680.h264Hdr = 0;
    vid680.h264Proc = 0;
    vid680.h264Close = 0;
    vid680.h264SurfLock = 0;
    vid680.h264SurfUnlock = 0;
    vid680.bsmInit = 0;
    vid680.bsmDeInit = 0;
    vid680.bsmOut = 0;
}

static void vid680_close_sw(void) {
    if (vid680.swDec) {
        edge264_close(&vid680.swDec);
        vid680.swDec = 0;
    }
}

static void vid680_teardown_hw(void) {
#ifdef NEXT696
    if (vid680.fbPending696 && vid680.vr && vid680.cvrWait) vid680.cvrWait(vid680.vr);
#else
    if (vid680.vr && vid680.cvrWait) vid680.cvrWait(vid680.vr);
#endif
#ifdef NEXT696
    vid680.fbPending696 = 0u;
    vid680.fbIdx696 = 0u;
    if (vid680.vr && vid680.fbSurf2_696 && vid680.cvrDestroySurf) {
        vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf2_696);
        vid680.fbSurf2_696 = 0;
    }
#endif
    if (vid680.vr && vid680.fbSurf && vid680.cvrDestroySurf) {
        vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf);
        vid680.fbSurf = 0;
    }
    vid680_close_sw();
    vid680_close_hw_dec_libs();
    if (vid680.vr && vid680.cvrDelete) {
        vid680.cvrDelete(vid680.vr);
        vid680.vr = 0;
    }
    if (vid680.hVR && vid680.freeLib) { vid680.freeLib(vid680.hVR); vid680.hVR = 0; }
    vid680.vrOk = 0;
    vid680.hwOk = 0;
    vid680.hdrOk = 0;
    vid680.fbReady = 0;
}

static int vid680_init_vr(U hwnd, int require_fb) {
    int rc;
    if (vid680.vrOk) return (!require_fb || vid680_has_cvr_fb()) ? 1 : 0;
    vid680.loadLib = (Vid680LoadLibFn)find(L"LoadLibraryW");
    vid680.freeLib = (Vid680FreeLibFn)find(L"FreeLibrary");
    if (!vid680.loadLib || !vid680.freeLib) { vid680.initErr = 1u; return 0; }

    vid680.hVR = vid680.loadLib(L"\\StaticStore\\I9\\BHVidRenderer.dll");
    if (!vid680.hVR) { vid680.initErr = 2u; return 0; }
    vid680.cvrCreate   = (FnCvrCreate680)GetProcAddressW(vid680.hVR, L"CVR_CreateVideoRender");
    vid680.cvrDelete   = (FnCvrDelete680)GetProcAddressW(vid680.hVR, L"CVR_DeleteVideoRender");
    vid680.cvrSetFmt   = (FnCvrSetFmt680)GetProcAddressW(vid680.hVR, L"CVR_SetVideoFormat");
    vid680.cvrSetDisp  = (FnCvrSetDisp680)GetProcAddressW(vid680.hVR, L"CVR_SetDisplayMode");
    vid680.cvrSetDst   = (FnCvrSetDst680)GetProcAddressW(vid680.hVR, L"CVR_SetDstRect");
    vid680.cvrSetLayer = (FnCvrSetLayer680)GetProcAddressW(vid680.hVR, L"CVR_SetRenderLayer");
    vid680.cvrWait     = (FnCvrWait680)GetProcAddressW(vid680.hVR, L"CVR_WaitComplete");
    if (!vid680.cvrCreate || !vid680.cvrDelete || !vid680.cvrSetFmt || !vid680.cvrSetDisp ||
        !vid680.cvrSetDst || !vid680.cvrSetLayer || !vid680.cvrWait) {
        vid680.initErr = 3u;
        return 0;
    }
    vid680.cvrCreateSurf  = (FnCvrCreateSurf680)GetProcAddressW(vid680.hVR, L"CVR_CreateSurface");
    vid680.cvrDestroySurf = (FnCvrDestroySurf680)GetProcAddressW(vid680.hVR, L"CVR_DestroySurface");
    vid680.cvrLockSurf    = (FnCvrLockSurf680)GetProcAddressW(vid680.hVR, L"CVR_LockSurface");
    vid680.cvrUnlockSurf  = (FnCvrUnlockSurf680)GetProcAddressW(vid680.hVR, L"CVR_UnlockSurface");
    vid680.cvrRender      = (FnCvrRender680)GetProcAddressW(vid680.hVR, L"CVR_Render");
    if (require_fb && !vid680_has_cvr_fb()) {
        vid680.initErr = 3u;
        return 0;
    }
    rc = vid680.cvrCreate(&vid680.vr, hwnd);
    if (rc != 0 || !vid680.vr) { vid680.initErr = 8u; return 0; }
    vid680.vrOk = 1u;
    return 1;
}

static int vid680_init_sw(U hwnd) {
    Edge264Settings s;
    int rc;
    if (vid680.swDec && vid680.vrOk) return 1;
    if (vid680.hwFailed) return 0;
    vid680.hwTried = 1u;

    if (!vid680_init_vr(hwnd, 1)) {
        vid680.hwFailed = 1u;
        vid680_teardown_hw();
        return 0;
    }
    vid680_wipe_mem(&s, sizeof(s));
    s.alloc_cb = vid680_e264_alloc;
    s.free_cb = vid680_e264_free;
    s.n_threads = 1u;
    s.max_level = 31u;
    rc = edge264_open(&vid680.swDec, &s);
    if (rc != 0 || !vid680.swDec) {
        vid680.initErr = 12u;
        vid680.hwFailed = 1u;
        vid680_teardown_hw();
        return 0;
    }
    vid680.swMode = 1u;
    vid680.fbMode = 1u;
    vid680.hwOk = 1u;
    vid680.hwInit = 1u;
    vid680.flags |= V680_F_HW_INIT_OK | V680_F_FB_MODE | V680_F_SW_MODE;
    return 1;
}

static int vid680_init_hw(U hwnd) {
    int rc;
    if (vid680.hwOk) return 1;
    if (vid680.hwFailed) return 0;
    vid680.hwTried = 1u;

    if (!vid680_init_vr(hwnd, 0)) goto fail;

    /* Strict dependency load order matching probe/h264test.c:677-697 */
    vid680.hBSM = vid680.loadLib(L"\\StaticStore\\I9\\BHSurfMgr.dll");
    if (!vid680.hBSM) { vid680.initErr = 4u; goto fail; }
    vid680.bsmInit   = (FnBsmInit680)GetProcAddressW(vid680.hBSM, L"BSM_Init");
    vid680.bsmDeInit = (FnBsmDeInit680)GetProcAddressW(vid680.hBSM, L"BSM_DeInit");
    vid680.bsmOut    = (FnBsmOut680)GetProcAddressW(vid680.hBSM, L"BSM_OutputSurf");
    if (!vid680.bsmInit || !vid680.bsmDeInit || !vid680.bsmOut) {
        vid680.initErr = 5u; goto fail;
    }

    vid680.hH264 = vid680.loadLib(L"\\StaticStore\\I9\\Filters\\h264decdll.dll");
    if (!vid680.hH264) { vid680.initErr = 6u; goto fail; }
    vid680.h264Open       = (FnH264Open680)GetProcAddressW(vid680.hH264, L"h264_dec_open");
    vid680.h264Hdr        = (FnH264Hdr680)GetProcAddressW(vid680.hH264, L"h264_dec_header");
    vid680.h264Proc       = (FnH264Proc680)GetProcAddressW(vid680.hH264, L"h264_dec_process");
    vid680.h264Close      = (FnH264Close680)GetProcAddressW(vid680.hH264, L"h264_dec_close");
    vid680.h264SurfLock   = (FnH264SurfLock680)GetProcAddressW(vid680.hH264, L"h264_dec_surface_lock");
    vid680.h264SurfUnlock = (FnH264SurfUnlock680)GetProcAddressW(vid680.hH264, L"h264_dec_surface_unlock");
    if (!vid680.h264Open || !vid680.h264Hdr || !vid680.h264Proc || !vid680.h264Close) {
        vid680.initErr = 7u; goto fail;
    }

    rc = vid680.bsmInit(vid680.vr);
    if (rc == 0) {
        vid680.bsmInited = 1u;
        vid680.dec = vid680.h264Open(0u, 0u, 1u);
    }
    if (!vid680.dec && vid680_has_fb_exports()) {
        vid680.fbMode = 1u;
        vid680.flags |= V680_F_FB_MODE;
        vid680.dec = vid680.h264Open(0u, 0u, 0u);
    }
    if (!vid680.dec) {
        vid680.initErr = vid680.bsmInited ? 10u : 9u;
        goto fail;
    }

    vid680.hwOk = 1u;
    vid680.hwInit = 1u;
    vid680.flags |= V680_F_HW_INIT_OK;
    return 1;

fail:
    vid680.hwFailed = 1u;
    vid680_teardown_hw();
    return 0;
}

static int vid680_setup_vr(U w, U h) {
    Rect680 src = { 0, 0, (int)w, (int)h };
    /* 16-pixel aligned Y stride matching car-proven probe/h264test.c:754-780 */
    U ySt = (w + 15u) & ~15u;
    U uvSt = ySt >> 1;
    if (vid680.cvrSetFmt(vid680.vr, 1u, w, h, &src, &ySt, &uvSt) != 0) {
        vid680.initErr = 11u;
        vid680.hwFailed = 1u;
        vid680_teardown_hw();
        return 0;
    }
    vid680.cvrSetDisp(vid680.vr, 0u, 0u, 0u);
#ifdef NEXT683
    /* Real BHVidRenderer.dll strictly requires fullscreen (0.0, 0.0, 1.0, 1.0)
       when CVR_SetDisplayMode(vr, 0, 0, 0) is active (0x101600-0x1016fc). */
    if (w < 16u || h < 16u ||
        vid680.cvrSetDst(vid680.vr, 0u, 0u, 0x3F800000u, 0x3F800000u) != 0) {
        if (vid680.ring) M681(&vid680.ring->input681, RectErr)++;
        vid680.initErr = 683u;
        vid680.hwFailed = 1u;
        return 0;
    }
#elif defined(NEXT681)
    /* Keep the phone canvas untouched. Display it at (0,0)..(720,432);
       normalized origin zero avoids width-vs-right ABI ambiguity. The local
       controls are OUTSIDE the overlay. Reject a failed or mismatched rect. */
    if(w!=800u || h!=480u ||
       vid680.cvrSetDst(vid680.vr,0u,0u,0x3f666666u,0x3f666666u)!=0) {
        if(vid680.ring)M681(&vid680.ring->input681,RectErr)++;
        vid680.initErr=681u;
        vid680.hwFailed=1u;
        return 0;
    }
#else
    vid680.cvrSetDst(vid680.vr, 0u, 0u, 0x3F800000u, 0x3F800000u);
#endif
    vid680.cvrSetLayer(vid680.vr, 0u, 0u, 0u);
    vid680.width = w;
    vid680.height = h;
    vid680.yStride = ySt ? ySt : w;
    vid680.uvStride = uvSt ? uvSt : (vid680.yStride >> 1);
    vid680.hdrOk = 1u;
    vid680.flags |= V680_F_HDR_OK;
    return 1;
}

static int vid680_copy_planes_to_cvr(const B *srcY, const B *srcU, const B *srcV,
                                     U srcYSt, U srcUVSt, U w, U h) {
    if (!vid680_has_cvr_fb() || !vid680.vr || !srcY || !srcU || !srcV) return 0;
    if (!vid680.fbSurf) {
        if (vid680.cvrCreateSurf(vid680.vr, &vid680.fbSurf, 1u) != 0 || !vid680.fbSurf) {
            vid680.fbSurf = 0;
            return 0;
        }
#ifdef NEXT696
        vid680.fbSurf2_696 = 0;
        if (vid680.cvrCreateSurf(vid680.vr, &vid680.fbSurf2_696, 1u) != 0 || vid680.fbSurf2_696 == vid680.fbSurf) {
            vid680.fbSurf2_696 = 0;
        }
        vid680.fbIdx696 = 0u;
        vid680.fbPending696 = 0u;
#endif
        vid680.fbReady = 1u;
    }
    int ok = 0;
#ifdef NEXT696
    void *targetSurf = (vid680.fbSurf2_696 && vid680.fbIdx696) ? vid680.fbSurf2_696 : vid680.fbSurf;
#ifdef NEXT697
    U mark697=GetTickCount();
    if (vid680.fbSurf2_696) vid680.cost697[4]++;
#endif
    if (!vid680.fbSurf2_696 && vid680.fbPending696) {
        vid680.cvrWait(vid680.vr);
        vid680.fbPending696 = 0u;
    }
#ifdef NEXT697
    vid680.cost697[2]+=GetTickCount()-mark697; mark697=GetTickCount();
#endif
    if (vid680.cvrLockSurf(vid680.vr, targetSurf) == 0) {
#ifdef NEXT697
        vid680.cost697[0]+=GetTickCount()-mark697; mark697=GetTickCount();
#endif
        B *dstBase = *(B **)((B *)targetSurf + 4);
#else
#ifdef NEXT695
    /* 6.95: wait for previous async flip BEFORE locking fbSurf so the surface is never
       overwritten mid-read and Lock -> fast_copy -> Unlock -> Render runs hot in cache. */
    vid680.cvrWait(vid680.vr);
#endif
    if (vid680.cvrLockSurf(vid680.vr, vid680.fbSurf) == 0) {
        B *dstBase = *(B **)((B *)vid680.fbSurf + 4);
#endif
        if (dstBase) {
            U alignedH = (h + 7u) & ~7u;
            U halfW = w >> 1;
            U halfH = h >> 1;
            U row;

            B *dstY = dstBase;
            B *dstU = dstBase + vid680.yStride * alignedH;
            B *dstV = dstU + vid680.uvStride * (alignedH >> 1);
#ifdef NEXT690
            if (vid680.yStride == srcYSt && srcYSt == w) {
                vid680_fast_copy(dstY, srcY, w * h);
            } else {
                for (row = 0; row < h; row++) {
                    vid680_fast_copy(dstY + row * vid680.yStride, srcY + row * srcYSt, w);
                }
            }
            if (vid680.uvStride == srcUVSt && srcUVSt == halfW) {
                vid680_fast_copy(dstU, srcU, halfW * halfH);
                vid680_fast_copy(dstV, srcV, halfW * halfH);
            } else {
                for (row = 0; row < halfH; row++) {
                    vid680_fast_copy(dstU + row * vid680.uvStride, srcU + row * srcUVSt, halfW);
                }
                for (row = 0; row < halfH; row++) {
                    vid680_fast_copy(dstV + row * vid680.uvStride, srcV + row * srcUVSt, halfW);
                }
            }
#else
            for (row = 0; row < h; row++) {
                vid680_fast_copy(dstY + row * vid680.yStride, srcY + row * srcYSt, w);
            }
            for (row = 0; row < halfH; row++) {
                vid680_fast_copy(dstU + row * vid680.uvStride, srcU + row * srcUVSt, halfW);
            }
            for (row = 0; row < halfH; row++) {
                vid680_fast_copy(dstV + row * vid680.uvStride, srcV + row * srcUVSt, halfW);
            }
#endif
#ifdef NEXT696
            vid680.cvrUnlockSurf(vid680.vr, targetSurf);
#ifdef NEXT697
            vid680.cost697[1]+=GetTickCount()-mark697; mark697=GetTickCount();
#endif
            if (vid680.fbPending696) {
                vid680.cvrWait(vid680.vr);
                vid680.fbPending696 = 0u;
            }
#ifdef NEXT697
            vid680.cost697[2]+=GetTickCount()-mark697; mark697=GetTickCount();
#endif
            if (vid680.cvrRender(vid680.vr, targetSurf, 0u) == 0) {
#ifdef NEXT697
                vid680.cost697[3]+=GetTickCount()-mark697;
#endif
                ok = 1;
                vid680.fbPending696 = 1u;
                if (vid680.fbSurf2_696) vid680.fbIdx696 ^= 1u;
                vid680.fbRenOk++;
                vid680.renOk++;
                vid680.flags |= V680_F_RENDERED | V680_F_FB_USED;
            } else {
                vid680.renErr++;
            }
        } else {
            vid680.cvrUnlockSurf(vid680.vr, targetSurf);
            vid680.renErr++;
        }
#else
            vid680.cvrUnlockSurf(vid680.vr, vid680.fbSurf);
#ifdef NEXT695
            /* cvrWait already completed before cvrLockSurf above. */
#elif defined(NEXT692) && !defined(NEXT693)
            /* 6.92: avoid blocking single-core CPU up to 16.6 ms on VSync in SW decode mode. */
            if (!vid680.swMode) vid680.cvrWait(vid680.vr);
#else
            /* 6.93 restores CVR_WaitComplete before CVR_Render in SW mode to prevent UI tearing/bounce. */
            vid680.cvrWait(vid680.vr);
#endif
            if (vid680.cvrRender(vid680.vr, vid680.fbSurf, 0u) == 0) {
                ok = 1;
                vid680.fbRenOk++;
                vid680.renOk++;
                vid680.flags |= V680_F_RENDERED | V680_F_FB_USED;
            } else {
                vid680.renErr++;
            }
        } else {
            vid680.cvrUnlockSurf(vid680.vr, vid680.fbSurf);
            vid680.renErr++;
        }
#endif
    } else {
        vid680.renErr++;
    }
    return ok;
}

/* Exact port of probe/h264test.c:854-912 I420 software-copy fallback renderer for MVED1 Mode-2. */
static int vid680_copy_i420_and_render(void) {
    if (!vid680_has_fb_exports() || !vid680.vr || !vid680.dec) return 0;
    U planes[3];
    planes[0] = planes[1] = planes[2] = 0;
    if (vid680.h264SurfLock(vid680.dec, 1u, 1u, planes) != 0) return 0;
    U srcYSt = (vid680.width + 15u) & ~15u;
    U srcUVSt = srcYSt >> 1;
    int ok = vid680_copy_planes_to_cvr((const B *)(uintptr_t)planes[0],
                                       (const B *)(uintptr_t)planes[1],
                                       (const B *)(uintptr_t)planes[2],
                                       srcYSt, srcUVSt, vid680.width, vid680.height);
    vid680.h264SurfUnlock(vid680.dec);
    return ok;
}

static int vid680_open_header_with_fallback(const B *buf, U len) {
    H264DecParam680 hp;
    vid680_wipe_mem(&hp, sizeof(hp));
    hp.inBuf = buf;
    hp.inLen = len;
    int hrc = vid680.h264Hdr(vid680.dec, &hp);
    if (hrc == 0 && hp.width >= 16u && hp.width <= 1920u && hp.height >= 16u && hp.height <= 1088u) {
        vid680.hdrErr = 0u;
        return vid680_setup_vr(hp.width, hp.height);
    }
    vid680.hdrErr = vid680_encode_rc(hrc ? hrc : -99);

    /* Automatic Mode-2 fallback if Mode-1 BSM rejects stream header */
    if (!vid680.fbMode && vid680_has_fb_exports()) {
        vid680_close_dec();
        vid680.fbMode = 1u;
        vid680.flags |= V680_F_FB_MODE;
        vid680.dec = vid680.h264Open(0u, 0u, 0u);
        if (vid680.dec) {
            vid680_wipe_mem(&hp, sizeof(hp));
            hp.inBuf = buf;
            hp.inLen = len;
            int hrc2 = vid680.h264Hdr(vid680.dec, &hp);
            if (hrc2 == 0 && hp.width >= 16u && hp.width <= 1920u && hp.height >= 16u && hp.height <= 1088u) {
                vid680.hdrErr = 0u;
                return vid680_setup_vr(hp.width, hp.height);
            }
            vid680.hdrErr = vid680_encode_rc(hrc2 ? hrc2 : -99);
        }
    }
    vid680.decErr++;
    return 0;
}

static void vid680_sw_decode_au(const B *buf, U len) {
    static const B aud_nal[2] = { 0x09u, 0xF0u };
    U cur = 0u;
    const B *nal = 0;
    U nlen = 0u;
    U t0 = GetTickCount();
    int had_vcl = 0;

    if (!vid680.swDec || !vid680.vr) return;
    while (vid680_next_nal(buf, len, &cur, &nal, &nlen)) {
        U nt = nal[0] & 0x1fu;
        int rc = edge264_decode_nal(vid680.swDec, nal, (size_t)nlen, 0, 0);
        if (rc != 0 && rc != EDGE264_NOFRAME) {
            if (rc == EDGE264_NOTSUP || rc == EDGE264_BADSTREAM || rc == EDGE264_NOMEM) {
                vid680.decErr++;
                vid680.lastProcErr = (U)rc;
#ifdef NEXT693
                if (vid680.ring && vid680.ring->magic == VID680_MAGIC)
                    vid680.ring->cfg688.dec_err_seq = vid680.decErr;
#endif
            }
        }
        if (nt == 1u || nt == 5u) had_vcl = 1;
    }
    /* Emit the decoded frame immediately (0-frame latency) via AUD boundary. */
    if (had_vcl) {
        (void)edge264_decode_nal(vid680.swDec, aud_nal, sizeof(aud_nal), 0, 0);
    }
    U dms = GetTickCount() - t0;
#ifdef NEXT681
    vid681_cost(1u,dms);
#endif
    if (dms > vid680.maxDecMs) vid680.maxDecMs = dms;

    Edge264Frame fr;
    while (edge264_get_frame(vid680.swDec, &fr) == 0) {
        U w = fr.fmt.width;
        U h = fr.fmt.height;
        vid680.decOk++;
        if (w < 16u || w > 1920u || h < 16u || h > 1088u) {
            vid680.decErr++;
            vid680.hdrErr = 99u;
#ifdef NEXT693
            if (vid680.ring && vid680.ring->magic == VID680_MAGIC)
                vid680.ring->cfg688.dec_err_seq = vid680.decErr;
#endif
            continue;
        }
        if (!vid680.hdrOk || w != vid680.width || h != vid680.height) {
#ifdef NEXT696
            if (vid680.fbPending696 && vid680.cvrWait && vid680.vr) vid680.cvrWait(vid680.vr);
            vid680.fbPending696 = 0u;
            vid680.fbIdx696 = 0u;
            if (vid680.fbSurf2_696 && vid680.cvrDestroySurf) {
                vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf2_696);
                vid680.fbSurf2_696 = 0;
            }
#endif
            if (vid680.fbSurf && vid680.cvrDestroySurf) {
                vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf);
                vid680.fbSurf = 0;
            }
            if (!vid680_setup_vr(w, h)) return;
        }
        U r0 = GetTickCount();
        (void)vid680_copy_planes_to_cvr(fr.samples[0], fr.samples[1], fr.samples[2],
                                        fr.fmt.stride_Y, fr.fmt.stride_C, w, h);
        U rms = GetTickCount() - r0;
#ifdef NEXT681
        vid681_cost(0u,rms);
#endif
        if (rms > vid680.maxRenMs) vid680.maxRenMs = rms;
    }
}

static void vid680_decode_frame(U hwnd, const B *buf, U len, U flags, U sps_gen) {
    U is_idr = (flags & VID680_SLOT_IDR) != 0u;
    if (vid680.hdrOk && sps_gen != vid680.lastSpsGen && is_idr) {
        vid680.lastSpsGen = sps_gen;
        vid680.flags |= V680_F_REHEADER;
        if (vid680.swMode) {
            vid680.hdrOk = 0u;
            edge264_end_sequence(vid680.swDec);
        } else {
            vid680.hdrOk = 0u;
            if (!vid680_open_header_with_fallback(buf, len)) return;
        }
    }
    if (!vid680.hdrOk && !is_idr) {
        vid680.waitIdr++;
        return;
    }
    if (!vid680.hwOk) {
        U prof = 0u, cabac = 0u;
        vid680_scan_profile(buf, len, &prof, &cabac);
        vid680.lastSpsGen = sps_gen;
        if (prof == 66u && !cabac) {
            if (!vid680_init_hw(hwnd)) {
                /* HW load/open failed: fall back to edge264 SW + BHVidRenderer overlay */
                vid680.hwFailed = 0u;
                vid680.initErr = 0u;
                if (!vid680_init_sw(hwnd)) return;
            }
        } else {
            if (!vid680_init_sw(hwnd)) return;
        }
    }
    if (vid680.swMode) {
        vid680_sw_decode_au(buf, len);
        return;
    }
    if (!vid680.hdrOk) {
        vid680.lastSpsGen = sps_gen;
        if (!vid680_open_header_with_fallback(buf, len)) {
            /* If Baseline HW header still fails and CVR overlay is available, try SW edge264 */
            if (vid680.vrOk && vid680_has_cvr_fb()) {
                vid680_close_hw_dec_libs();
                vid680.decErr = (vid680.decErr > 0u) ? (vid680.decErr - 1u) : 0u;
                vid680.hwOk = 0u;
                if (vid680_init_sw(hwnd)) {
                    vid680_sw_decode_au(buf, len);
                }
            }
            return;
        }
    }

    /* Exact rc == -11 multi-frame drain loop matching probe/h264test.c:939-1041 */
    const B *ptr = buf;
    U rem = len;
    U draining = 0u;
    for (U iter = 0; iter < 16u && (rem > 0u || draining); iter++) {
        H264DecParam680 dp;
        dp.field0 = 0;
        dp.width = vid680.width;
        dp.height = vid680.height;
        dp.inBuf = rem ? ptr : buf;
        dp.inLen = rem ? rem : len;
        dp.outSurf = 0;

        U t0 = GetTickCount();
        int rc = vid680.h264Proc(vid680.dec, &dp);
        U dms = GetTickCount() - t0;
#ifdef NEXT681
        vid681_cost(1u,dms);
#endif
        if (dms > vid680.maxDecMs) vid680.maxDecMs = dms;

        if (rc == 0 || rc == -11) {
            if (!draining) {
                U consumed = dp.inLen;
                if (consumed == 0u || consumed > rem) {
                    ptr += rem;
                    rem = 0u;
                } else {
                    ptr += consumed;
                    rem -= consumed;
                }
            } else {
                vid680.drainCnt++;
            }
            vid680.decOk++;

            U r0 = GetTickCount();
            if (!vid680.fbMode && dp.outSurf != 0) {
                vid680.cvrWait(vid680.vr);
                int rrc = vid680.bsmOut(dp.outSurf, 0u);
                if (rrc == 0) {
                    vid680.renOk++;
                    vid680.flags |= V680_F_RENDERED;
                } else {
                    vid680.renErr++;
                    if (vid680_has_fb_exports()) (void)vid680_copy_i420_and_render();
                }
            } else {
                if (!vid680.fbMode) vid680.nullSurf++;
                if (vid680_has_fb_exports()) (void)vid680_copy_i420_and_render();
            }
            U rms = GetTickCount() - r0;
#ifdef NEXT681
            vid681_cost(0u,rms);
#endif
            if (rms > vid680.maxRenMs) vid680.maxRenMs = rms;

            draining = (rc == -11) ? 1u : 0u;
        } else if (draining && rc == -1) {
            break;
        } else {
            vid680.decErr++;
            vid680.lastProcErr = vid680_encode_rc(rc);
#ifdef NEXT693
            if (vid680.ring && vid680.ring->magic == VID680_MAGIC)
                vid680.ring->cfg688.dec_err_seq = vid680.decErr;
#endif
            break;
        }
    }
}

static void vid680_poll(U hwnd) {
    VidRing680 *r = vid680.ring;
    U max_slots;
    if (!r || r->magic != VID680_MAGIC || r->stop_flag) return;
#ifdef NEXT681
    /* The first IDR selects SW mode only INSIDE the loop. Never spend
       four consecutive soft decodes in the window procedure on startup. */
    max_slots=1u;
#else
    max_slots = vid680.swMode ? 1u : 4u;
#endif
    for (U n = 0; n < max_slots; n++) {
        U rd = r->rd_seq;
        U wr = r->wr_seq;
        if (rd == wr) break;
        vid680_barrier();
#ifdef NEXT684
        if (r->cfg684.need_idr) {
            vid680.waitIdr += (U)(wr - rd);
            vid680_barrier();
            r->rd_seq = wr;
            break;
        }
#endif
        /* Smart IDR catch-up: if behind in the ring and a newer IDR is queued, jump straight to it. */
        if (vid680.swMode && (U)(wr - rd) > 1u) {
            U latest_idr = rd;
            U found = 0u;
            for (U s = rd + 1u; s != wr; s++) {
                if (r->slot[s & (VID680_SLOTS - 1u)].flags & VID680_SLOT_IDR) {
                    latest_idr = s;
                    found = 1u;
                }
            }
            if (found) rd = latest_idr;
        }
        VidSlot680 *sl = &r->slot[rd & (VID680_SLOTS - 1u)];
#ifdef NEXT681
        Touch681 *it=&r->input681;
        U ix=rd&7u;
        U at=it->at[ix], scene=it->scene[ix], post=it->post[ix], before=vid680.renOk;
        if(at)t681_max(&M681(it,FrameWait),t681_ms(it)-at);
#endif
        U flen = sl->len;
        U fflags = sl->flags;
        U sps_gen = r->sps_gen;
#ifdef NEXT695
        /* 6.95: zero-copy in-place NAL decode directly from the SPSC ring slot before advancing rd_seq. */
        if (flen > 0u && flen <= VID680_SLOT_CAP) {
#ifdef NEXT684
            extern volatile unsigned edge264_skip_deblock;
            edge264_skip_deblock = r->cfg684.skip_deblock ? 1u : 0u;
#endif
            vid680_decode_frame(hwnd, sl->data, flen, fflags, sps_gen);
        } else {
            flen = 0u;
        }
        vid680_barrier();
        r->rd_seq = rd + 1u;
        if (flen > 0u) {
#else
        if (flen > 0u && flen <= VID680_SLOT_CAP) {
            vid680_fast_copy(vid680Frame, sl->data, flen);
        } else {
            flen = 0u;
        }
        vid680_barrier();
        r->rd_seq = rd + 1u;
        if (flen > 0u) {
#ifdef NEXT684
            extern volatile unsigned edge264_skip_deblock;
            edge264_skip_deblock = r->cfg684.skip_deblock ? 1u : 0u;
#endif
            vid680_decode_frame(hwnd, vid680Frame, flen, fflags, sps_gen);
#endif
#ifdef NEXT681
            if(vid680.renOk!=before) {
                U now=t681_ms(it);
                if(!M681(it,FrameAt))M681(it,FrameAt)=now;
                if(M681(it,LastRenderAt))
                    t681_max(&M681(it,IdleMax),now-M681(it,LastRenderAt));
                M681(it,LastRenderAt)=now;
                if(post) {
                    M681(it,AfterRender)+=vid680.renOk-before;
                    if(!M681(it,ShownAt))M681(it,ShownAt)=now;
                } else M681(it,BeforeRender)+=vid680.renOk-before;
                vid681Scene=scene;
                vid681Config=sps_gen;
            }
#endif
#if defined(NEXT692) && !defined(NEXT694)
            /* 6.92+: if another frame is already queued, post WM_APP+1 so the next frame starts
               after pending touch/UI messages without waiting for the 10 ms timer.
               6.93: yield 1 ms between chained frames so single-core ARM never starves device.exe USB/lwIP. */
            if (vid680.swMode && hwnd && r->rd_seq != r->wr_seq && !r->stop_flag) {
                static U (*postMsg692)(U, U, U, U);
                static U postMsgTried692;
#ifdef NEXT693
                static void (*sleep693)(U);
#endif
                if (!postMsgTried692) {
                    postMsgTried692 = 1u;
                    U mod = GetModuleHandleW(L"coredll.dll");
                    if (mod) {
                        postMsg692 = (U (*)(U, U, U, U))GetProcAddressW(mod, L"PostMessageW");
#ifdef NEXT693
                        sleep693 = (void (*)(U))GetProcAddressW(mod, L"Sleep");
#endif
                    }
                }
#ifdef NEXT693
                if (sleep693) sleep693(1u);
#endif
                if (postMsg692) (void)postMsg692(hwnd, 0x8001u, 0u, 0u);
            }
#endif
        }
    }
}

#ifdef NEXT683
static void vid683_pause_overlay(void) {
#ifdef NEXT696
    if (vid680.fbPending696 && vid680.vr && vid680.cvrWait) vid680.cvrWait(vid680.vr);
#else
    if (vid680.vr && vid680.cvrWait) vid680.cvrWait(vid680.vr);
#endif
#ifdef NEXT696
    vid680.fbPending696 = 0u;
    vid680.fbIdx696 = 0u;
    if (vid680.vr && vid680.fbSurf2_696 && vid680.cvrDestroySurf) {
        vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf2_696);
        vid680.fbSurf2_696 = 0;
    }
#endif
    if (vid680.vr && vid680.fbSurf && vid680.cvrDestroySurf) {
        vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf);
        vid680.fbSurf = 0;
    }
    if (vid680.vr && vid680.cvrDelete) {
        vid680.cvrDelete(vid680.vr);
        vid680.vr = 0;
    }
    vid680.vrOk = 0u;
    vid680.hdrOk = 0u;
    vid680.fbReady = 0u;
}
static int vid683_resume_overlay(U hwnd) {
    if (!vid680.vrOk) {
        if (vid680.hVR && vid680.cvrCreate) {
            int rc = vid680.cvrCreate(&vid680.vr, hwnd);
            if (rc != 0 || !vid680.vr) { vid680.initErr = 8u; return 0; }
            vid680.vrOk = 1u;
        } else if (!vid680_init_vr(hwnd, 1)) {
            return 0;
        }
    }
    U w = vid680.width ? vid680.width : 800u;
    U h = vid680.height ? vid680.height : 480u;
    return vid680_setup_vr(w, h);
}
#endif
static void vid680_teardown(void) {
    if (vid680.tornDown) return;
    vid680.tornDown = 1u;
    if (vid680.ring) {
        vid680.ring->stop_flag = 1u;
        vid680_barrier();
        vid680.pushed   = vid680.ring->pushed;
        vid680.dropFull = vid680.ring->dropped_full;
        vid680.dropBig  = vid680.ring->dropped_big;
        vid680.badNal   = vid680.ring->bad_nal;
    }
    vid680_teardown_hw();
    vid680_wipe_mem(vid680Frame, sizeof(vid680Frame));
    if (vid680.ring) {
        vid680_wipe_payloads(vid680.ring);
#ifdef NEXT681
        vid680_wipe_mem(&vid680.ring->input681,sizeof(Touch681));
#endif
        UnmapViewOfFile(vid680.ring);
        vid680.ring = 0;
    }
    if (vid680.map) {
        CloseHandle(vid680.map);
        vid680.map = 0;
    }
    vid680.flags |= V680_F_TEARDOWN_OK;
}

static void vid680_report(void) {
    field(L"lwV680Flags=",     vid680.flags);
    field(L" lwV680RingOk=",   vid680.ringOk);
    field(L" lwV680Pushed=",   vid680.pushed);
    field(L" lwV680DropFull=", vid680.dropFull);
    field(L" lwV680DropBig=",  vid680.dropBig);
    field(L" lwV680BadNal=",   vid680.badNal);
    field(L" lwV680HwInit=",   vid680.hwInit);
    field(L" lwV680InitErr=",  vid680.initErr);
    field(L" lwV680HdrOk=",    (vid680.flags & V680_F_HDR_OK) ? 1u : 0u);
    field(L" lwV680HdrErr=",   vid680.hdrErr);
    add(L"\r\n");
    field(L"lwV680Width=",       vid680.width);
    field(L" lwV680Height=",     vid680.height);
    field(L" lwV680DecOk=",      vid680.decOk);
    field(L" lwV680DecErr=",     vid680.decErr);
    field(L" lwV680RenOk=",      vid680.renOk);
    field(L" lwV680RenErr=",     vid680.renErr);
    field(L" lwV680FbRenOk=",    vid680.fbRenOk);
    field(L" lwV680NullSurf=",   vid680.nullSurf);
    field(L" lwV680DrainCnt=",   vid680.drainCnt);
    field(L" lwV680WaitIdr=",    vid680.waitIdr);
    field(L" lwV680LastProcErr=",vid680.lastProcErr);
    field(L" lwV680MaxDecMs=",   vid680.maxDecMs);
    field(L" lwV680MaxRenMs=",   vid680.maxRenMs);
    add(L"\r\n");
}

#endif
