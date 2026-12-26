#ifndef VID683_ASYNC_H
#define VID683_ASYNC_H

/* Async background edge264 decode worker + double-buffered I420 staging for 6.83.
   Runs ONLY inside IPSD683.EXE (never inside device.exe / IPUSB683.DLL).
   Design:
   - Worker thread owns edge264 decoder (pure RAM) and writes decoded I420 planes into
     the back staging buffer, keeping ~1.7 s soft-decode completely off the UI thread.
   - UI thread owns BHVidRenderer DirectDraw surface and runs the fast ~21 ms
     CVR_LockSurface -> memcpy -> CVR_Render, plus instant re-present when Quick Menu closes.
   - Baseline CAVLC streams automatically fall back to sync HW decode on the UI thread. */

typedef U (*Vid683CreateThreadFn)(void *, U, U (*)(void *), void *, U, U *);
#ifdef NEXT684
typedef int (*Vid684CeSetPrioFn)(U, int);
extern volatile unsigned edge264_skip_deblock;
#endif
extern U WaitForSingleObject(U, U);
extern void Sleep(U);

typedef struct {
    B *buf;
    U cap;
    U w, h, yStride, uvStride;
    U seq, scene, sps_gen, post, decMs;
    volatile U uiReading;
} VidStage683;

static B vid683WorkFrame[VID680_SLOT_CAP];

static struct {
    U thread;
    volatile U stop;
    volatile U started;
    volatile U useSyncHw;
    volatile U failed;
    volatile U latestIdx;
    volatile U readySeq;
    U presentedSeq;
    U lastPresentedIdx;
    U hasPresented;
    U lastSpsGen;
    U hdrReset;
    Edge264Decoder *swDec;
    VidStage683 stage[2];
    void (*sleepFn)(U);
} async683;

static void vid683_stage_free(void) {
    for (U i = 0u; i < 2u; i++) {
        if (async683.stage[i].buf) {
            vid680_wipe_mem(async683.stage[i].buf, async683.stage[i].cap);
            edge264_wince_free(async683.stage[i].buf);
            async683.stage[i].buf = 0;
            async683.stage[i].cap = 0u;
        }
        async683.stage[i].w = async683.stage[i].h = 0u;
        async683.stage[i].seq = 0u;
    }
}

static int vid683_stage_ensure(VidStage683 *st, U w, U h) {
    U ySt = (w + 15u) & ~15u;
    U uvSt = ySt >> 1;
    U alH = (h + 7u) & ~7u;
    U need = ySt * alH + uvSt * alH;
    if (st->buf && st->cap >= need) return 1;
    if (st->buf) {
        vid680_wipe_mem(st->buf, st->cap);
        edge264_wince_free(st->buf);
        st->buf = 0;
        st->cap = 0u;
    }
    st->buf = (B *)edge264_wince_aligned_alloc(16u, need);
    if (!st->buf) return 0;
    st->cap = need;
    return 1;
}

static int vid683_worker_open_sw(void) {
    Edge264Settings s;
    int rc;
    if (async683.swDec) return 1;
    vid680_wipe_mem(&s, sizeof(s));
    s.alloc_cb = vid680_e264_alloc;
    s.free_cb = vid680_e264_free;
    s.n_threads = 1u;
    s.max_level = 31u;
    rc = edge264_open(&async683.swDec, &s);
    if (rc != 0 || !async683.swDec) {
        vid680.initErr = 12u;
        async683.failed = 1u;
        return 0;
    }
    vid680.swMode = 1u;
    vid680.fbMode = 1u;
    vid680.hwInit = 1u;
    vid680.flags |= V680_F_HW_INIT_OK | V680_F_FB_MODE | V680_F_SW_MODE;
    return 1;
}

/* Single decode iteration callable both by the background thread and directly by unit tests.
   Returns 1 if a slot was consumed, 0 if ring was empty or paused. */
static int vid683_worker_step(void) {
    static const B aud_nal[2] = { 0x09u, 0xF0u };
    VidRing680 *r = vid680.ring;
    if (!r || r->magic != VID680_MAGIC || r->stop_flag || async683.stop || async683.useSyncHw || async683.failed) {
        return 0;
    }
    U rd = r->rd_seq;
    U wr = r->wr_seq;
    if (rd == wr) return 0;
    vid680_barrier();

#if defined(NEXT684) && !defined(NEXT687)
    /* Drop one snapshot, not one slot. Once rd_seq moves the producer may
       immediately append a fresh IDR and clear need_idr. No stale P may remain. */
    if (r->cfg684.need_idr) {
        r->cfg683.asyncDrops += (U)(wr - rd);
        vid680_barrier();
        r->rd_seq = wr;
        return 1;
    }
#endif
    /* Smart IDR catch-up: jump straight to the newest IDR when multiple frames are queued. */
    if ((U)(wr - rd) > 1u) {
        U latest_idr = rd, found = 0u;
        for (U s = rd + 1u; s != wr; s++) {
            if (r->slot[s & (VID680_SLOTS - 1u)].flags & VID680_SLOT_IDR) {
                latest_idr = s;
                found = 1u;
            }
        }
        if (found) {
            r->cfg683.asyncDrops += (U)(latest_idr - rd);
            rd = latest_idr;
        }
    }

    VidSlot680 *sl = &r->slot[rd & (VID680_SLOTS - 1u)];
    Touch681 *it = &r->input681;
    U ix = rd & 7u;
    U at = it->at[ix], scene = it->scene[ix], post = it->post[ix];
    if (at) t681_max(&M681(it, FrameWait), t681_ms(it) - at);

    U flen = sl->len;
    U fflags = sl->flags;
    U sps_gen = r->sps_gen;
    if (flen > 0u && flen <= VID680_SLOT_CAP) {
        vid680_fast_copy(vid683WorkFrame, sl->data, flen);
    } else {
        flen = 0u;
    }
    vid680_barrier();
    r->rd_seq = rd + 1u;
    if (flen == 0u) return 1;

    U is_idr = (fflags & VID680_SLOT_IDR) != 0u;
#ifdef NEXT684
    edge264_skip_deblock = r->cfg684.skip_deblock ? 1u : 0u;
#endif
    if (!async683.swDec) {
        U prof = 0u, cabac = 0u;
        vid680_scan_profile(vid683WorkFrame, flen, &prof, &cabac);
        async683.lastSpsGen = sps_gen;
        if (prof == 66u && !cabac && !is_idr) {
            vid680.waitIdr++;
            return 1;
        }
        if (prof == 66u && !cabac) {
            /* Baseline CAVLC: hand back cleanly to UI-thread sync HW path without dropping this IDR. */
            r->rd_seq = rd;
            async683.useSyncHw = 1u;
            return 0;
        }
        if (!is_idr) {
            vid680.waitIdr++;
            return 1;
        }
        if (!vid683_worker_open_sw()) return 0;
    } else if (sps_gen != async683.lastSpsGen && is_idr) {
        async683.lastSpsGen = sps_gen;
        vid680.flags |= V680_F_REHEADER;
        edge264_end_sequence(async683.swDec);
    }

    U cur = 0u, nlen = 0u;
    const B *nal = 0;
    int had_vcl = 0;
    U t0 = GetTickCount();
    while (vid680_next_nal(vid683WorkFrame, flen, &cur, &nal, &nlen)) {
        U nt = nal[0] & 0x1fu;
        int rc = edge264_decode_nal(async683.swDec, nal, (size_t)nlen, 0, 0);
        if (rc != 0 && rc != EDGE264_NOFRAME) {
            if (rc == EDGE264_NOTSUP || rc == EDGE264_BADSTREAM || rc == EDGE264_NOMEM) {
                vid680.decErr++;
                vid680.lastProcErr = (U)rc;
            }
        }
        if (nt == 1u || nt == 5u) had_vcl = 1;
    }
    if (had_vcl) {
        (void)edge264_decode_nal(async683.swDec, aud_nal, sizeof(aud_nal), 0, 0);
    }
    U dms = GetTickCount() - t0;
    vid681_cost(1u, dms);
    if (dms > vid680.maxDecMs) vid680.maxDecMs = dms;

    Edge264Frame fr;
    while (edge264_get_frame(async683.swDec, &fr) == 0) {
        U w = fr.fmt.width;
        U h = fr.fmt.height;
        vid680.decOk++;
        if (w < 16u || w > 1920u || h < 16u || h > 1088u) {
            vid680.decErr++;
            vid680.hdrErr = 99u;
            continue;
        }
        U back = 1u - (async683.latestIdx & 1u);
        while (async683.stage[back].uiReading && !async683.stop) {
            if (async683.sleepFn) async683.sleepFn(1u);
        }
        if (async683.stop) break;
        VidStage683 *st = &async683.stage[back];
        if (!vid683_stage_ensure(st, w, h)) {
            vid680.decErr++;
            vid680.lastProcErr = 98u;
            continue;
        }
        U ySt = (w + 15u) & ~15u;
        U uvSt = ySt >> 1;
        U alH = (h + 7u) & ~7u;
        U halfW = w >> 1;
        U halfH = h >> 1;
        B *dstY = st->buf;
        B *dstU = dstY + ySt * alH;
        B *dstV = dstU + uvSt * (alH >> 1);
        for (U row = 0u; row < h; row++) {
            vid680_fast_copy(dstY + row * ySt, fr.samples[0] + row * fr.fmt.stride_Y, w);
        }
        for (U row = 0u; row < halfH; row++) {
            vid680_fast_copy(dstU + row * uvSt, fr.samples[1] + row * fr.fmt.stride_C, halfW);
            vid680_fast_copy(dstV + row * uvSt, fr.samples[2] + row * fr.fmt.stride_C, halfW);
        }
        st->w = w;
        st->h = h;
        st->yStride = ySt;
        st->uvStride = uvSt;
        st->scene = scene;
        st->sps_gen = sps_gen;
        st->post = post;
        st->decMs = dms;
        st->seq = async683.readySeq + 1u;
        vid680_barrier();
        async683.latestIdx = back;
        vid680_barrier();
        async683.readySeq = st->seq;
        r->cfg683.asyncDecOk++;
    }
    return 1;
}

static U vid683_worker_proc(void *arg) {
    (void)arg;
    while (!async683.stop && !async683.useSyncHw && !async683.failed) {
        if (!vid683_worker_step()) {
#ifdef NEXT687
            if (async683.sleepFn) async683.sleepFn(2u);
#else
            if (async683.sleepFn) async683.sleepFn(5u);
#endif
        }
#if defined(NEXT684) && !defined(NEXT687)
        else if (async683.sleepFn) {
            async683.sleepFn(1u);
        }
#endif
    }
    return 0u;
}

static int vid683_async_start(U enabled) {
    vid680_wipe_mem(&async683, sizeof(async683));
    if (!enabled) {
        async683.useSyncHw = 1u;
        return 0;
    }
    U lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) {
        async683.useSyncHw = 1u;
        return 0;
    }
    Vid683CreateThreadFn createTh = (Vid683CreateThreadFn)GetProcAddressW(lib, L"CreateThread");
    async683.sleepFn = (void (*)(U))GetProcAddressW(lib, L"Sleep");
    if (!createTh || !async683.sleepFn) {
        async683.useSyncHw = 1u;
        return 0;
    }
    async683.thread = createTh(0, 0, vid683_worker_proc, 0, 0, 0);
    if (!async683.thread) {
        async683.useSyncHw = 1u;
        return 0;
    }
#ifdef NEXT684
    {
        Vid684CeSetPrioFn setPrio = (Vid684CeSetPrioFn)GetProcAddressW(lib, L"CeSetThreadPriority");
#ifdef NEXT688
        U ok = (setPrio && setPrio(async683.thread, 252)) ? 1u : 0u;
#elif defined(NEXT687)
        U ok = (setPrio && setPrio(async683.thread, 251)) ? 1u : 0u;
#else
        U ok = (setPrio && setPrio(async683.thread, 253)) ? 1u : 0u;
#endif
        if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
            vid680.ring->cfg684.worker_prio_ok = ok;
        }
    }
#endif
    async683.started = 1u;
    return 1;
}

static void vid683_async_stop(void) {
    async683.stop = 1u;
    if (async683.thread) {
        (void)WaitForSingleObject(async683.thread, 3000u);
        CloseHandle(async683.thread);
        async683.thread = 0;
    }
    if (async683.swDec) {
        edge264_close(&async683.swDec);
        async683.swDec = 0;
    }
    vid683_stage_free();
    vid680_wipe_mem(vid683WorkFrame, sizeof(vid683WorkFrame));
    async683.started = 0u;
}

/* Present one cached staging slot via fullscreen BHVidRenderer overlay on the UI thread. */
static int vid683_present_slot(U hwnd, U idx) {
    VidStage683 *st = &async683.stage[idx & 1u];
    if (!st->buf || !st->w || !st->h) return 0;
    if (!vid680_init_vr(hwnd, 1)) {
        vid680.hwFailed = 1u;
        return 0;
    }
    if (!vid680.hdrOk || st->w != vid680.width || st->h != vid680.height) {
        if (vid680.fbSurf && vid680.cvrDestroySurf) {
            vid680.cvrDestroySurf(vid680.vr, vid680.fbSurf);
            vid680.fbSurf = 0;
        }
        if (!vid680_setup_vr(st->w, st->h)) return 0;
    }
    U alH = (st->h + 7u) & ~7u;
    const B *srcY = st->buf;
    const B *srcU = srcY + st->yStride * alH;
    const B *srcV = srcU + st->uvStride * (alH >> 1);
    U r0 = GetTickCount();
    int ok = vid680_copy_planes_to_cvr(srcY, srcU, srcV, st->yStride, st->uvStride, st->w, st->h);
    U rms = GetTickCount() - r0;
    vid681_cost(0u, rms);
    if (rms > vid680.maxRenMs) vid680.maxRenMs = rms;
    if (ok) {
        async683.lastPresentedIdx = idx & 1u;
        async683.hasPresented = 1u;
        if (vid680.ring) {
            Touch681 *it = &vid680.ring->input681;
            U now = t681_ms(it);
            if (!M681(it, FrameAt)) M681(it, FrameAt) = now;
            if (M681(it, LastRenderAt)) t681_max(&M681(it, IdleMax), now - M681(it, LastRenderAt));
            M681(it, LastRenderAt) = now;
            if (st->post) {
                M681(it, AfterRender)++;
                if (!M681(it, ShownAt)) M681(it, ShownAt) = now;
            } else {
                M681(it, BeforeRender)++;
            }
        }
        vid681Scene = st->scene;
        vid681Config = st->sps_gen;
    }
    return ok;
}

static void vid683_re_present_last(U hwnd) {
    if (!async683.hasPresented) return;
    U idx = async683.lastPresentedIdx & 1u;
    async683.stage[idx].uiReading = 1u;
    vid680_barrier();
    (void)vid683_present_slot(hwnd, idx);
    vid680_barrier();
    async683.stage[idx].uiReading = 0u;
}

/* UI-thread poll: if async worker is running (or staged frames exist in unit tests),
   blit the newest decoded I420 frame directly. Otherwise fall back to sync vid680_poll(). */
static void vid683_poll(U hwnd, int overlay_paused) {
    if (!vid680.ring || vid680.ring->magic != VID680_MAGIC || vid680.ring->stop_flag) return;
    if ((async683.started && !async683.useSyncHw) || async683.readySeq != async683.presentedSeq) {
        if (overlay_paused) return;
        if (async683.readySeq != async683.presentedSeq) {
            U idx = async683.latestIdx & 1u;
            async683.stage[idx].uiReading = 1u;
            vid680_barrier();
            if (idx != (async683.latestIdx & 1u)) {
                async683.stage[idx].uiReading = 0u;
                idx = async683.latestIdx & 1u;
                async683.stage[idx].uiReading = 1u;
                vid680_barrier();
            }
            U target_seq = async683.stage[idx].seq;
            (void)vid683_present_slot(hwnd, idx);
            vid680_barrier();
            async683.stage[idx].uiReading = 0u;
            async683.presentedSeq = target_seq;
        }
        return;
    }
    if (overlay_paused) return;
    vid680_poll(hwnd);
}

#endif
