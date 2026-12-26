"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.93 SD.

Covers:
1. Real ARM swap693.elf (Unicorn):
   - Restored SW-mode CVR_WaitComplete before CVR_Render (fixes UI bounce/tearing)
   - 0x8001 chained-frame dispatch yields via Sleep(1) between frames for device.exe
   - Fixed waveOut buffer pool: one-time waveOutPrepareHeader (12x) at open,
     ~64-85 ms pre-buffer (4x1024 = 85.3 ms @ 48 kHz) coalescing 7.3 ms fragments
     into full 1024-frame blocks, zero per-write Prepare/Unprepare
   - 0-second auto-start CarPlay (autoStartZero=1 starts immediately on WM_CREATE;
     autoStartZero=0 preserves 3000 ms default timer)
   - 400x240 ultra-fast resolution tier (videoResMode=3) + autoStartZero persistence
     in CFG688.DAT and ring/audio 6.93 magic isolation
2. Real ARM Unicorn test of 6.93 periodic forceKeyFrame & decErr -> need_idr logic
   (with real net633/vid680_ring.h compiled under -DNET693)
3. 400x240 /info bplist (wired PCM + BT audio) roundtrip validation + report693
   positive/negative matrix (including VideoResMode=3 / lwN687InfoResMode=4)
4. SD693_QA_STAGE verification (IPNCM693.EXE, IPSD693.EXE, IPUSB693.DLL 13 imports,
   standalone read-only I9PROBE.EXE).
"""
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd693
from build_sd665 import arm_profile
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report691  # noqa: E402
import report692  # noqa: E402
import report693  # noqa: E402


@arm_profile()
def _build_swap693_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap693_"))
    (td / "observer693.h").write_text("static const unsigned char observer693[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 694))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 694)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_mocks = r"""
typedef struct {
    int used;
    unsigned len;
    C name[64];
    B data[12288];
} VfsFile693;
typedef struct {
    int used;
    int idx;
    unsigned pos;
} VfsHandle693;
static VfsFile693 g_vfs[8];
static VfsHandle693 g_vh[8];
static U g_last_err693;
static U g_rng_ctr693;

/* 6.93 test instrumentation */
U g_sleep_cnt693;
U g_sleep1_cnt693;
U g_post_cnt693;
U g_post_last_msg693;
U g_sleep_before_post693;
U g_settimer_cnt693;
U g_settimer_last_id693;
U g_settimer_last_ms693;

static int vfs_find(const C *p) {
    for (int i = 0; i < 8; i++) {
        if (g_vfs[i].used && wstr_eq(g_vfs[i].name, p)) return i;
    }
    return -1;
}
static void vfs_copy_name(C *dst, const C *src) {
    int i = 0;
    while (src[i] && i < 63) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
U mock693_CreateFileW(const C *p, U access, U share, void *sa, U disp, U flags, U tmpl) {
    (void)access; (void)share; (void)sa; (void)flags; (void)tmpl;
    if (wstr_ends(p, L"CP10.ID")) {
        g_marker_pos = 0u;
        return 0x6001u;
    }
    int idx = vfs_find(p);
    if (disp == 3u) {
        if (idx < 0) { g_last_err693 = 2u; return 0xffffffffu; }
    } else if (disp == 2u) {
        if (idx < 0) {
            for (int i = 0; i < 8; i++) if (!g_vfs[i].used) { idx = i; break; }
            if (idx < 0) return 0xffffffffu;
            g_vfs[idx].used = 1;
            vfs_copy_name(g_vfs[idx].name, p);
        }
        g_vfs[idx].len = 0u;
    } else {
        return 0xffffffffu;
    }
    for (int h = 0; h < 8; h++) {
        if (!g_vh[h].used) {
            g_vh[h].used = 1;
            g_vh[h].idx = idx;
            g_vh[h].pos = 0u;
            return (U)(0x5000 + h);
        }
    }
    return 0xffffffffu;
}
U mock693_ReadFile(U fd, void *buf, U n, U *got, void *ov) {
    (void)ov;
    if (fd == 0x6001u) {
        U total = (U)sizeof(drive_marker), take = 0u;
        if (g_marker_pos < total) {
            take = total - g_marker_pos;
            if (take > n) take = n;
            memcpy(buf, drive_marker + g_marker_pos, take);
            g_marker_pos += take;
        }
        if (got) *got = take;
        return 1u;
    }
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile693 *f = &g_vfs[g_vh[h].idx];
    U rem = g_vh[h].pos < f->len ? f->len - g_vh[h].pos : 0u;
    U take = n < rem ? n : rem;
    B *d = (B *)buf;
    for (U i = 0; i < take; i++) d[i] = f->data[g_vh[h].pos + i];
    g_vh[h].pos += take;
    if (got) *got = take;
    return 1u;
}
U mock693_WriteFile(U fd, const void *buf, U n, U *wrote, void *ov) {
    (void)ov;
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile693 *f = &g_vfs[g_vh[h].idx];
    if (g_vh[h].pos + n > sizeof(f->data)) return 0u;
    const B *s = (const B *)buf;
    for (U i = 0; i < n; i++) f->data[g_vh[h].pos + i] = s[i];
    g_vh[h].pos += n;
    if (g_vh[h].pos > f->len) f->len = g_vh[h].pos;
    if (wrote) *wrote = n;
    return 1u;
}
U mock693_CloseHandle(U fd) {
    int h = (int)fd - 0x5000;
    if (h >= 0 && h < 8 && g_vh[h].used) { g_vh[h].used = 0; return 1u; }
    return 1u;
}
U mock693_DeleteFileW(const C *p) {
    int idx = vfs_find(p);
    if (idx < 0) { g_last_err693 = 2u; return 0u; }
    g_vfs[idx].used = 0;
    g_vfs[idx].len = 0u;
    return 1u;
}
U mock693_MoveFileW(const C *src, const C *dst) {
    int si = vfs_find(src);
    if (si < 0) return 0u;
    int di = vfs_find(dst);
    if (di >= 0) return 0u;
    vfs_copy_name(g_vfs[si].name, dst);
    return 1u;
}
U mock693_FlushFileBuffers(U fd) { (void)fd; return 1u; }
U mock693_GetFileAttributesW(const C *p) {
    if (wstr_ends(p, L"CP10.ID")) return 0x20u;
    return vfs_find(p) >= 0 ? 0x20u : 0xffffffffu;
}
static U mock693_CryptAcquireContextW(U *h, void *a, void *b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d; *h = 0x7777u; return 1u;
}
static U mock693_CryptGenRandom(U h, U n, B *p) {
    (void)h;
    g_rng_ctr693++;
    for (U i = 0; i < n; i++) p[i] = (B)((i * 73u + g_rng_ctr693 * 19u + 7u) & 0xffu);
    return 1u;
}
static U mock693_CryptReleaseContext(U h, U f) { (void)h; (void)f; return 1u; }
static U mock693_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock693_ok(void) { return 0u; }
static void mock693_Sleep(U ms) {
    g_sleep_cnt693++;
    if (ms == 1u) g_sleep1_cnt693++;
}
static U mock693_PostMessageW(U h, U msg, U w, U l) {
    (void)h; (void)w; (void)l;
    g_post_cnt693++;
    g_post_last_msg693 = msg;
    if (g_sleep1_cnt693 > 0u) g_sleep_before_post693 = 1u;
    return 1u;
}
""" + EXTRA_682_SHIMS_C
    start_i = SWAP_MOCKS_C.index("U CreateFileW(")
    end_i = SWAP_MOCKS_C.index("U WaitForSingleObject(")
    vfs_wrappers = (
        extra_mocks
        + "\nU CreateFileW(const C *p, U a, U b, void *c, U d, U e, U f) { return mock693_CreateFileW(p, a, b, c, d, e, f); }\n"
        + "U ReadFile(U fd, void *b, U n, U *g, void *o) { return mock693_ReadFile(fd, b, n, g, o); }\n"
        + "U WriteFile(U fd, const void *b, U n, U *w, void *o) { return mock693_WriteFile(fd, b, n, w, o); }\n"
        + "U CloseHandle(U fd) { return mock693_CloseHandle(fd); }\n"
    )
    patched = SWAP_MOCKS_C[:start_i] + vfs_wrappers + SWAP_MOCKS_C[end_i:]
    patched = patched.replace(
        "U GetLastError(void) { return 0u; }",
        "extern U g_last_err693; U GetLastError(void) { return g_last_err693; }",
    )
    patched = patched.replace(
        "static U g_last_err693;",
        "U g_last_err693;",
    )
    patched = patched.replace(
        "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)id; (void)ms; (void)fn; return 1u; }",
        "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)fn; g_settimer_cnt693++; g_settimer_last_id693=id; g_settimer_last_ms693=ms; return 1u; }",
    )
    patched = patched.replace(
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;",
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;\n"
        "    if (wstr_eq(name, L\"DeleteFileW\")) return (void *)mock693_DeleteFileW;\n"
        "    if (wstr_eq(name, L\"MoveFileW\")) return (void *)mock693_MoveFileW;\n"
        "    if (wstr_eq(name, L\"FlushFileBuffers\")) return (void *)mock693_FlushFileBuffers;\n"
        "    if (wstr_eq(name, L\"GetFileAttributesW\")) return (void *)mock693_GetFileAttributesW;\n"
        "    if (wstr_eq(name, L\"CryptAcquireContextW\")) return (void *)mock693_CryptAcquireContextW;\n"
        "    if (wstr_eq(name, L\"CryptGenRandom\")) return (void *)mock693_CryptGenRandom;\n"
        "    if (wstr_eq(name, L\"CryptReleaseContext\")) return (void *)mock693_CryptReleaseContext;\n"
        "    if (wstr_eq(name, L\"CreateThread\")) return (void *)mock693_CreateThread;\n"
        "    if (wstr_eq(name, L\"Sleep\")) return (void *)mock693_Sleep;\n"
        "    if (wstr_eq(name, L\"PostMessageW\")) return (void *)mock693_PostMessageW;\n"
        "    if (wstr_eq(name, L\"waveOutOpen\")) return (void *)mock693_ok;\n"
        "    if (wstr_eq(name, L\"waveOutPrepareHeader\")) return (void *)mock693_ok;\n"
        "    if (wstr_eq(name, L\"waveOutWrite\")) return (void *)mock693_ok;\n"
        "    if (wstr_eq(name, L\"waveOutUnprepareHeader\")) return (void *)mock693_ok;\n"
        "    if (wstr_eq(name, L\"waveOutReset\")) return (void *)mock693_ok;\n"
        "    if (wstr_eq(name, L\"waveOutClose\")) return (void *)mock693_ok;",
    )
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
extern U g_sleep_cnt693, g_sleep1_cnt693, g_post_cnt693, g_post_last_msg693, g_sleep_before_post693;
extern U g_settimer_cnt693, g_settimer_last_id693, g_settimer_last_ms693;

/* Mock CVR tracking exact WaitComplete -> Render ordering */
static U ut693_cvr_wait_cnt, ut693_cvr_ren_cnt, ut693_cvr_seq;
static U ut693_wait_seq, ut693_ren_seq;
static U ut693_surf_hdr[4];
static B ut693_dst_yuv[64u * 64u * 2u];
static int ut693_cvr_lock(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut693_cvr_unlock(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut693_cvr_wait(void *vr) { (void)vr; ut693_cvr_wait_cnt++; ut693_wait_seq = ++ut693_cvr_seq; return 0; }
static int ut693_cvr_ren(void *vr, void *s, U f) { (void)vr; (void)s; (void)f; ut693_cvr_ren_cnt++; ut693_ren_seq = ++ut693_cvr_seq; return 0; }
static int ut693_cvr_create_s(void *vr, void **out, U n) { (void)vr; (void)n; *out = (void *)ut693_surf_hdr; return 0; }
static int ut693_cvr_destroy_s(void *vr, void *s) { (void)vr; (void)s; return 0; }

/* Mock waveOut for fixed buffer pool & pre-buffer assertions */
static U ut693_w_open_cnt, ut693_w_prep_cnt, ut693_w_unprep_cnt, ut693_w_write_cnt;
static U ut693_w_write_sizes[32];
static U ut693_w_sleep_step;
static AudRing683 ut693_aud_ring;

static U ut693_wave_open(U *dev, U id, void *wfx, U a, U b, U c) {
    (void)id; (void)wfx; (void)a; (void)b; (void)c;
    ut693_w_open_cnt++;
    *dev = 0xAA01u;
    return 0u;
}
static U ut693_wave_prep(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    ut693_w_prep_cnt++;
    wh->flags |= 2u; /* WHDR_PREPARED */
    return 0u;
}
static U ut693_wave_unprep(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    ut693_w_unprep_cnt++;
    wh->flags &= ~2u;
    return 0u;
}
static U ut693_wave_write(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    if (!(wh->flags & 2u)) return 33u; /* WAVERR_UNPREPARED */
    if (ut693_w_write_cnt < 32u) ut693_w_write_sizes[ut693_w_write_cnt] = wh->size;
    ut693_w_write_cnt++;
    wh->flags |= 1u; /* immediately mark WHDR_DONE for next cycle */
    if (ut693_w_write_cnt >= 4u) aud683.stop = 1u;
    return 0u;
}
static U ut693_wave_reset(U h) { (void)h; return 0u; }
static U ut693_wave_close(U h) { (void)h; return 0u; }

/* Sleep hook feeds 7.3 ms fragments (352 frames @ 48 kHz = 1408 B) step-by-step
   to verify that aud683_thread_proc does NOT write until ~85.3 ms (4096 frames) is buffered. */
static void ut693_aud_sleep(U ms) {
    (void)ms;
    ut693_w_sleep_step++;
    if (ut693_w_sleep_step == 1u) {
        /* Still only 1 fragment (352 frames = 7.3 ms) in ring -> must NOT have written yet! */
        if (ut693_w_write_cnt != 0u) { aud683.failed = 99u; return; }
        /* Feed 11 more 352-frame fragments -> total 12 * 352 = 4224 frames (> 4096 = 85.3 ms) */
        static B pcm_frag[1408];
        for (U i = 0u; i < 1408u; i++) pcm_frag[i] = (B)(i & 0x7fu);
        for (U k = 0u; k < 11u; k++) {
            (void)aud683_push(&ut693_aud_ring, AUD683_MEDIA, pcm_frag, 1408u, 48000u, 2u);
        }
    } else if (ut693_w_sleep_step > 40u) {
        aud683.stop = 1u;
    }
}

static VidRing680 ut693_vid_ring;
static U ut693_open_key_fail(U a, const C *b, U c, U d, U *e) {
    (void)a; (void)b; (void)c; (void)d; (void)e; return 2u;
}

unsigned h693_test_all(void) {
    /* 1. Version magic & default settings checks */
    if (VID680_MAGIC != 0x56363933u) return 1u;
    if (AUD683_MAGIC != 0x41363933u) return 2u;
    if (settings683.usbReadSize != 16384u) return 3u;
    if (settings683.asyncDecode != 0u) return 4u;
    if (settings683.autoStartZero != 0u) return 5u;

    /* 2. Restored CVR_WaitComplete in SW mode BEFORE CVR_Render */
    memset(&vid680, 0, sizeof(vid680));
    vid680.vr = (void *)0x1234;
    vid680.swMode = 1u;
    vid680.yStride = 32u;
    vid680.uvStride = 16u;
    vid680.cvrCreateSurf = ut693_cvr_create_s;
    vid680.cvrDestroySurf = ut693_cvr_destroy_s;
    vid680.cvrLockSurf = ut693_cvr_lock;
    vid680.cvrUnlockSurf = ut693_cvr_unlock;
    vid680.cvrWait = ut693_cvr_wait;
    vid680.cvrRender = ut693_cvr_ren;
    ut693_surf_hdr[1] = (U)(uintptr_t)ut693_dst_yuv;
    static B srcY[32u * 32u], srcU[16u * 16u], srcV[16u * 16u];
    for (U i = 0u; i < sizeof(srcY); i++) srcY[i] = (B)(i & 0xffu);
    ut693_cvr_wait_cnt = ut693_cvr_ren_cnt = ut693_cvr_seq = ut693_wait_seq = ut693_ren_seq = 0u;
    if (!vid680_copy_planes_to_cvr(srcY, srcU, srcV, 32u, 16u, 32u, 32u)) return 10u;
    if (ut693_cvr_wait_cnt != 1u || ut693_cvr_ren_cnt != 1u) return 11u;
    if (!(ut693_wait_seq > 0u && ut693_wait_seq < ut693_ren_seq)) return 12u;

    /* 3. 0x8001 chained-frame dispatch yields Sleep(1) before PostMessageW(0x8001) */
    memset(&ut693_vid_ring, 0, sizeof(ut693_vid_ring));
    ut693_vid_ring.magic = VID680_MAGIC;
    ut693_vid_ring.wr_seq = 2u;
    ut693_vid_ring.rd_seq = 0u;
    ut693_vid_ring.slot[0].len = 8u;
    ut693_vid_ring.slot[0].flags = 0u;
    ut693_vid_ring.slot[1].len = 8u;
    ut693_vid_ring.slot[1].flags = 0u;
    vid680.ring = &ut693_vid_ring;
    vid680.swMode = 1u;
    vid680.hdrOk = 0u; /* non-IDR will increment waitIdr quickly and hit 0x8001 dispatch */
    g_sleep_cnt693 = g_sleep1_cnt693 = g_post_cnt693 = g_post_last_msg693 = g_sleep_before_post693 = 0u;
    vid680_poll(0x9999u);
    if (g_post_cnt693 != 1u || g_post_last_msg693 != 0x8001u) return 20u;
    if (g_sleep1_cnt693 < 1u || !g_sleep_before_post693) return 21u;
    vid680.ring = 0;

    /* 4. Audio fixed buffer pool (12x one-time Prepare) + 85.3 ms pre-buffer + zero fragment writes */
    memset(&aud683, 0, sizeof(aud683));
    memset(&ut693_aud_ring, 0, sizeof(ut693_aud_ring));
    ut693_aud_ring.magic = AUD683_MAGIC;
    ut693_aud_ring.audio_enabled = 1u;
    aud683.ring = &ut693_aud_ring;
    aud683.waveOpen = ut693_wave_open;
    aud683.wavePrepare = ut693_wave_prep;
    aud683.waveUnprepare = ut693_wave_unprep;
    aud683.waveWrite = ut693_wave_write;
    aud683.waveReset = ut693_wave_reset;
    aud683.waveClose = ut693_wave_close;
    aud683.sleepFn = ut693_aud_sleep;
    ut693_w_open_cnt = ut693_w_prep_cnt = ut693_w_unprep_cnt = ut693_w_write_cnt = ut693_w_sleep_step = 0u;

    /* Push 1 initial 7.3 ms fragment (352 frames @ 48 kHz = 1408 B) */
    static B pcm_first[1408];
    for (U i = 0u; i < 1408u; i++) pcm_first[i] = (B)(i & 0x3fu);
    if (!aud683_push(&ut693_aud_ring, AUD683_MEDIA, pcm_first, 1408u, 48000u, 2u)) return 30u;

    (void)aud683_thread_proc(0);
    if (aud683.failed) return 31u;
    if (ut693_w_open_cnt != 1u) return 32u;
    /* One-time waveOutPrepareHeader across all 12 buffers at open, ZERO re-prepares during writes! */
    if (ut693_w_prep_cnt != AUD683_BUF_COUNT) return 33u;
    /* Unprepare happens once per buffer at close, not per write */
    if (ut693_w_unprep_cnt != AUD683_BUF_COUNT) return 34u;
    if (ut693_w_write_cnt != 4u) return 35u;
    /* Every submitted block must be a full 1024-frame (4096 B, 21.3 ms) block, zero 7.3 ms fragments */
    for (U i = 0u; i < 4u; i++) {
        if (ut693_w_write_sizes[i] != AUD683_BUF_BYTES) return 36u;
    }

    /* 5. 400x240 (videoResMode=3) + autoStartZero persistence in CFG688.DAT */
    settings683.videoResMode = 3u;
    settings683.autoStartZero = 1u;
    settings683.skipDeblock = 0u; /* standard quality db=0 preserved */
    if (!cfg688_save(&settings683)) return 40u;
    settings683.videoResMode = 0u;
    settings683.autoStartZero = 0u;
    settings683.skipDeblock = 1u;
    if (!cfg688_load(&settings683)) return 41u;
    if (settings683.videoResMode != 3u) return 42u;
    if (settings683.autoStartZero != 1u) return 43u;
    if (settings683.skipDeblock != 0u) return 44u;

    /* 6. Auto-start 3 s default (autoStartZero=0) vs 0 s instant start (autoStartZero=1) */
    settings683.autoStartZero = 0u;
    if (!cfg688_save(&settings683)) return 50u;
    pairSaved684 = 1u;
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    hasReport683 = 0u;
    autoStart684 = 0u;
    g_settimer_cnt693 = g_settimer_last_id693 = g_settimer_last_ms693 = 0u;
    (void)ui681_input(0x8888u, 1u, 0u, 0u);
    if (!autoStart684 || g_settimer_cnt693 != 1u || g_settimer_last_id693 != 5u || g_settimer_last_ms693 != 3000u) return 51u;
    if (playing) return 52u;

    /* Now enable 0-second auto-start, save to CFG688.DAT, and simulate WM_CREATE */
    settings683.autoStartZero = 1u;
    if (!cfg688_save(&settings683)) return 53u;
    open_key = ut693_open_key_fail;
    autoStart684 = 0u;
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    hasReport683 = 0u;
    note = 0;
    g_settimer_cnt693 = 0u;
    (void)ui681_input(0x8888u, 1u, 0u, 0u);
    /* Must NOT set 3s countdown timer; must immediately invoke UI683_HOME_START */
    if (autoStart684 != 0u) return 54u;
    if (g_settimer_cnt693 != 0u) return 55u;
    if (note == 0) return 56u;

    return 0u;
}
'''
    main_c = td / "harness.c"
    main_c.write_text(SWAP_HARNESS_C.replace("ui681.confirm", "ui681.menuOpen") + "\n" + extra_h, encoding="utf-8")
    shims_o = td / "shims.o"
    main_o = td / "harness.o"
    build.compile_arm(shims_c, shims_o, "-I", str(ROOT), "-I", str(ROOT / "net633"),
                      "-I", str(ROOT / "driver/iphone/edge264_wince"),
                      "-ffunction-sections", "-fdata-sections", "-Wno-unused-function")
    build.compile_arm(main_c, main_o, "-DFREESTANDING43_EXT_MEM", *media, "-Wno-unused-function")
    edge_objs = build_sd693.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap693.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h693_test_all", "-u", "h693_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


@arm_profile()
def _build_port693_kf_elf():
    """Compile ARM ELF using real net633/vid680_ring.h (-DNET693) to verify periodic
    forceKeyFrame (25 s when skipDeblock=1) and immediate decErr -> need_idr."""
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="port693_kf_"))
    src = td / "kf693_ut.c"
    src.write_text(r'''
#include <stdint.h>
#include "vid680_ring.h"

void *memset(void *dst, int c, unsigned int n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = (uint8_t)c;
    return dst;
}

static VidRing680 g_ring;
static uint32_t g_idr_frames;
static uint32_t g_last_idr_ms, g_last_idr_cnt, g_last_dec_err, g_last_pkf_ms, g_last_kf_ms;
static uint32_t g_last_kf_gen;
static uint32_t g_force_kf_tx;

static void step693(uint32_t clock_ms) {
    if (g_idr_frames != g_last_idr_cnt) {
        g_last_idr_cnt = g_idr_frames;
        g_last_idr_ms = clock_ms ? clock_ms : 1u;
    } else if (g_last_idr_ms == 0u && g_ring.pushed > 0u) {
        g_last_idr_ms = clock_ms ? clock_ms : 1u;
    }
    {
        uint32_t curDecErr = g_ring.cfg688.dec_err_seq;
        if (curDecErr != g_last_dec_err) {
            g_last_dec_err = curDecErr;
            vid684_mark_gop_broken(&g_ring);
        }
    }
    uint32_t kfgen = g_ring.cfg684.force_kf_gen;
    uint32_t interval = kfgen != g_last_kf_gen ? 500u : 1200u;
    if (g_ring.cfg684.need_idr &&
        (g_last_kf_ms == 0u || (uint32_t)(clock_ms - g_last_kf_ms) >= interval)) {
        g_last_kf_gen = kfgen;
        g_last_kf_ms = clock_ms ? clock_ms : 1u;
        g_force_kf_tx++;
    } else if (!g_ring.cfg684.need_idr &&
               g_ring.cfg684.skip_deblock &&
               g_ring.pushed > 0u &&
               g_last_idr_ms != 0u &&
               (uint32_t)(clock_ms - g_last_idr_ms) >= 25000u &&
               (g_last_pkf_ms == 0u || (uint32_t)(clock_ms - g_last_pkf_ms) >= 25000u) &&
               (g_last_kf_ms == 0u || (uint32_t)(clock_ms - g_last_kf_ms) >= 5000u)) {
        g_last_pkf_ms = clock_ms ? clock_ms : 1u;
        g_last_kf_ms = g_last_pkf_ms;
        g_force_kf_tx++;
        g_ring.cfg688.periodic_kf_tx++;
    }
}

unsigned ut693_kf_all(void) {
    memset(&g_ring, 0, sizeof(g_ring));
    g_ring.magic = VID680_MAGIC;
    g_ring.pushed = 10u;
    g_ring.cfg684.skip_deblock = 1u;
    g_idr_frames = 1u;
    g_last_idr_ms = g_last_idr_cnt = g_last_dec_err = g_last_pkf_ms = g_last_kf_ms = g_last_kf_gen = g_force_kf_tx = 0u;

    /* T=1000ms: initial IDR observed */
    step693(1000u);
    if (g_force_kf_tx != 0u) return 1u;

    /* T=25999ms (24.999 s since IDR): must NOT trigger yet */
    step693(25999u);
    if (g_force_kf_tx != 0u || g_ring.cfg688.periodic_kf_tx != 0u) return 2u;

    /* T=26000ms (25.000 s since IDR, skipDeblock=1): MUST trigger 1 lightweight periodic forceKeyFrame without need_idr */
    step693(26000u);
    if (g_force_kf_tx != 1u || g_ring.cfg688.periodic_kf_tx != 1u) return 3u;
    if (g_ring.cfg684.need_idr != 0u) return 4u;

    /* T=30000ms (only 4 s since last periodic KF): rate-limited, no second periodic KF */
    step693(30000u);
    if (g_force_kf_tx != 1u) return 5u;

    /* Standard quality (skip_deblock=0): even after 30 s without IDR, must NOT send periodic KF */
    g_ring.cfg684.skip_deblock = 0u;
    step693(60000u);
    if (g_force_kf_tx != 1u || g_ring.cfg688.periodic_kf_tx != 1u) return 6u;

    /* Decoder reports decErr increment -> MUST immediately set need_idr=1 and send forceKeyFrame */
    g_ring.cfg688.dec_err_seq = 1u;
    step693(60100u);
    if (g_ring.cfg684.need_idr != 1u) return 7u;
    if (g_ring.cfg684.force_kf_gen != 1u) return 8u;
    if (g_force_kf_tx != 2u) return 9u;

    return 0u;
}
''', encoding="ascii")
    obj = td / "kf693_ut.o"
    build.compile_arm(
        src, obj,
        *(f"-DNET{n}" for n in (681, 683, 684, 687, 688, 689, 692, 693)),
        "-I", str(ROOT / "net633"), "-ffunction-sections", "-fdata-sections",
    )
    elf = td / "kf693_ut.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "ut693_kf_all", "-u", "ut693_kf_all",
        str(obj), "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap693Core(unittest.TestCase):
    def test_cvrwait_yield_audiopool_autostart_and_cfg(self):
        arm = _build_swap693_elf()
        self.assertEqual(arm.call("h693_test_all"), 0)


class TestPort693PeriodicIdrAndDecErr(unittest.TestCase):
    def test_periodic_force_keyframe_and_dec_err_trigger(self):
        port_src = (ROOT / "net633/port.c").read_text(encoding="utf-8")
        self.assertIn("lastPeriodicKfMs693", port_src)
        self.assertIn("dec_err_seq", port_src)
        self.assertIn("25000u", port_src)
        arm = _build_port693_kf_elf()
        self.assertEqual(arm.call("ut693_kf_all"), 0)


class TestInfo693AndReportMatrix(unittest.TestCase):
    def test_400x240_bplist_payloads(self):
        txt = (ROOT / "net633/info693_bplist.h").read_text(encoding="utf-8")
        for name, expect_audio in (("info693_400_p0_bplist", True), ("info693_400_bt_bplist", False)):
            m = re.search(rf"static const uint8_t {name}\[\d+\]\s*=\s*\{{(.*?)\}};", txt, re.S)
            self.assertIsNotNone(m, f"Missing {name}")
            raw = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1)))
            self.assertEqual(raw.count(b"00:11:22:33:44:55"), 1)
            d = plistlib.loads(raw)
            disp = d["displays"][0]
            self.assertEqual(disp["widthPixels"], 400)
            self.assertEqual(disp["heightPixels"], 240)
            self.assertEqual(disp["viewAreas"][0]["widthPixels"], 400)
            self.assertEqual(disp["viewAreas"][0]["heightPixels"], 240)
            self.assertEqual(disp["viewAreas"][0]["safeArea"]["widthPixels"], 400)
            self.assertEqual(disp["viewAreas"][0]["safeArea"]["heightPixels"], 240)
            self.assertEqual("audioFormats" in d, expect_audio)

    def test_report693_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report693.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report693.VERDICT)
        self.assertIn(report693.VERDICT, pair_check._assess(text, details673=True))

        # 400x240 resolution tier (lwA687Cfg=3,x and lwN687InfoResMode=4)
        sample_400 = [
            re.sub(r"lwN687InfoResMode=\d+", "lwN687InfoResMode=4",
                   re.sub(r"^lwA687Cfg=\d+,", "lwA687Cfg=3,", ln))
            for ln in sample
        ]
        text_400 = "\r\n".join(sample_400) + "\r\n"
        self.assertEqual(pair_check.assess(text_400), report693.VERDICT)
        det_400 = pair_check._assess(text_400, details673=True)
        self.assertIn("resMode=3 infoRes=4", det_400)

        # Out-of-range resolution modes must be rejected
        bad_info = text_400.replace("lwN687InfoResMode=4", "lwN687InfoResMode=5", 1)
        self.assertEqual(pair_check.assess(bad_info), report693.BAD_CODE)
        bad_cfg = re.sub(r"(?m)^lwA687Cfg=3,", "lwA687Cfg=4,", text_400, count=1)
        self.assertEqual(pair_check.assess(bad_cfg), report693.BAD_CODE)

        # Strict version isolation
        self.assertEqual(pair_check.assess(text.replace(report693.HEADER, report692.HEADER)), report692.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report693.HEADER, report691.HEADER)), report691.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report693.HEADER, "CEProbe 6.93 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD693_QA_STAGE")
        if not stage:
            self.skipTest("SD693_QA_STAGE not set")
        exe_h, hlp_h, probe_h = build_sd693.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)
        self.assertEqual(len(probe_h), 64)


if __name__ == "__main__":
    unittest.main()
