"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.94 SD.

Covers:
1. Real ARM swap694.elf (Unicorn):
   - 6.94 version magic isolation (VID680_MAGIC=0x56363934, AUD683_MAGIC=0x41363934)
     and defaults (videoResMode=2, usbReadSize=16384, asyncDecode=0, autoStartZero=0)
   - Fixed ui683_sync_cfg(): videoResMode=3 (400x240) propagates cleanly into
     cfg687.video_res_mode=3 (no longer clamped back to 0 / 800x480), while >=4 clamps to 0
   - Zero 0x8001 PostMessageW self-repost starvation: vid680_poll() consumes 1 frame with
     zero PostMessageW calls even when multiple frames remain queued, and window(0x8001)
     does not poll video
   - Local UI & menu gesture cutTick exemption: with msgTick < cutTick, Home Exit still
     calls DestroyWindow with Stale=0; during active playback, center taps are dropped
     as Stale while top-right triple-tap still opens Quick Menu and Resume closes it
   - Preserved 6.93 checks: SW CVR_WaitComplete before CVR_Render, fixed 12-slot waveOut
     buffer pool with 85.3 ms pre-buffer, and 3 s default vs 0 s instant auto-start
2. report694 + pair_check.py positive/negative matrix (including resMode=3 / infoRes=4
   and strict 6.93/6.94 version isolation)
3. SD694_QA_STAGE verification (IPNCM694.EXE, IPSD694.EXE, IPUSB694.DLL 13 imports).
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd694
from build_sd665 import arm_profile
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report692  # noqa: E402
import report693  # noqa: E402
import report694  # noqa: E402


@arm_profile()
def _build_swap694_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap694_"))
    (td / "observer694.h").write_text("static const unsigned char observer694[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 695))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 695)),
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
} VfsFile694;
typedef struct {
    int used;
    int idx;
    unsigned pos;
} VfsHandle694;
static VfsFile694 g_vfs[8];
static VfsHandle694 g_vh[8];
static U g_last_err694;
static U g_rng_ctr694;

/* 6.94 test instrumentation */
U g_post_cnt694;
U g_destroy_cnt694;
U g_settimer_cnt694;
U g_settimer_last_id694;
U g_settimer_last_ms694;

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
U mock694_CreateFileW(const C *p, U access, U share, void *sa, U disp, U flags, U tmpl) {
    (void)access; (void)share; (void)sa; (void)flags; (void)tmpl;
    if (wstr_ends(p, L"CP10.ID")) {
        g_marker_pos = 0u;
        return 0x6001u;
    }
    int idx = vfs_find(p);
    if (disp == 3u) {
        if (idx < 0) { g_last_err694 = 2u; return 0xffffffffu; }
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
U mock694_ReadFile(U fd, void *buf, U n, U *got, void *ov) {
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
    VfsFile694 *f = &g_vfs[g_vh[h].idx];
    U rem = g_vh[h].pos < f->len ? f->len - g_vh[h].pos : 0u;
    U take = n < rem ? n : rem;
    B *d = (B *)buf;
    for (U i = 0; i < take; i++) d[i] = f->data[g_vh[h].pos + i];
    g_vh[h].pos += take;
    if (got) *got = take;
    return 1u;
}
U mock694_WriteFile(U fd, const void *buf, U n, U *wrote, void *ov) {
    (void)ov;
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile694 *f = &g_vfs[g_vh[h].idx];
    if (g_vh[h].pos + n > sizeof(f->data)) return 0u;
    const B *s = (const B *)buf;
    for (U i = 0; i < n; i++) f->data[g_vh[h].pos + i] = s[i];
    g_vh[h].pos += n;
    if (g_vh[h].pos > f->len) f->len = g_vh[h].pos;
    if (wrote) *wrote = n;
    return 1u;
}
U mock694_CloseHandle(U fd) {
    int h = (int)fd - 0x5000;
    if (h >= 0 && h < 8 && g_vh[h].used) { g_vh[h].used = 0; return 1u; }
    return 1u;
}
U mock694_DeleteFileW(const C *p) {
    int idx = vfs_find(p);
    if (idx < 0) { g_last_err694 = 2u; return 0u; }
    g_vfs[idx].used = 0;
    g_vfs[idx].len = 0u;
    return 1u;
}
U mock694_MoveFileW(const C *src, const C *dst) {
    int si = vfs_find(src);
    if (si < 0) return 0u;
    int di = vfs_find(dst);
    if (di >= 0) return 0u;
    vfs_copy_name(g_vfs[si].name, dst);
    return 1u;
}
U mock694_FlushFileBuffers(U fd) { (void)fd; return 1u; }
U mock694_GetFileAttributesW(const C *p) {
    if (wstr_ends(p, L"CP10.ID")) return 0x20u;
    return vfs_find(p) >= 0 ? 0x20u : 0xffffffffu;
}
static U mock694_CryptAcquireContextW(U *h, void *a, void *b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d; *h = 0x7777u; return 1u;
}
static U mock694_CryptGenRandom(U h, U n, B *p) {
    (void)h;
    g_rng_ctr694++;
    for (U i = 0; i < n; i++) p[i] = (B)((i * 73u + g_rng_ctr694 * 19u + 7u) & 0xffu);
    return 1u;
}
static U mock694_CryptReleaseContext(U h, U f) { (void)h; (void)f; return 1u; }
static U mock694_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock694_ok(void) { return 0u; }
static void mock694_Sleep(U ms) { (void)ms; }
static U mock694_PostMessageW(U h, U msg, U w, U l) {
    (void)h; (void)msg; (void)w; (void)l;
    g_post_cnt694++;
    return 1u;
}
""" + EXTRA_682_SHIMS_C
    start_i = SWAP_MOCKS_C.index("U CreateFileW(")
    end_i = SWAP_MOCKS_C.index("U WaitForSingleObject(")
    vfs_wrappers = (
        extra_mocks
        + "\nU CreateFileW(const C *p, U a, U b, void *c, U d, U e, U f) { return mock694_CreateFileW(p, a, b, c, d, e, f); }\n"
        + "U ReadFile(U fd, void *b, U n, U *g, void *o) { return mock694_ReadFile(fd, b, n, g, o); }\n"
        + "U WriteFile(U fd, const void *b, U n, U *w, void *o) { return mock694_WriteFile(fd, b, n, w, o); }\n"
        + "U CloseHandle(U fd) { return mock694_CloseHandle(fd); }\n"
    )
    patched = SWAP_MOCKS_C[:start_i] + vfs_wrappers + SWAP_MOCKS_C[end_i:]
    patched = patched.replace(
        "U GetLastError(void) { return 0u; }",
        "extern U g_last_err694; U GetLastError(void) { return g_last_err694; }",
    )
    patched = patched.replace(
        "static U g_last_err694;",
        "U g_last_err694;",
    )
    patched = patched.replace(
        "U DestroyWindow(U h) { (void)h; call_log_add(99u); return 1u; }",
        "U DestroyWindow(U h) { (void)h; g_destroy_cnt694++; call_log_add(99u); return 1u; }",
    )
    patched = patched.replace(
        "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)id; (void)ms; (void)fn; return 1u; }",
        "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)fn; g_settimer_cnt694++; g_settimer_last_id694=id; g_settimer_last_ms694=ms; return 1u; }",
    )
    patched = patched.replace(
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;",
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;\n"
        "    if (wstr_eq(name, L\"DeleteFileW\")) return (void *)mock694_DeleteFileW;\n"
        "    if (wstr_eq(name, L\"MoveFileW\")) return (void *)mock694_MoveFileW;\n"
        "    if (wstr_eq(name, L\"FlushFileBuffers\")) return (void *)mock694_FlushFileBuffers;\n"
        "    if (wstr_eq(name, L\"GetFileAttributesW\")) return (void *)mock694_GetFileAttributesW;\n"
        "    if (wstr_eq(name, L\"CryptAcquireContextW\")) return (void *)mock694_CryptAcquireContextW;\n"
        "    if (wstr_eq(name, L\"CryptGenRandom\")) return (void *)mock694_CryptGenRandom;\n"
        "    if (wstr_eq(name, L\"CryptReleaseContext\")) return (void *)mock694_CryptReleaseContext;\n"
        "    if (wstr_eq(name, L\"CreateThread\")) return (void *)mock694_CreateThread;\n"
        "    if (wstr_eq(name, L\"Sleep\")) return (void *)mock694_Sleep;\n"
        "    if (wstr_eq(name, L\"PostMessageW\")) return (void *)mock694_PostMessageW;\n"
        "    if (wstr_eq(name, L\"waveOutOpen\")) return (void *)mock694_ok;\n"
        "    if (wstr_eq(name, L\"waveOutPrepareHeader\")) return (void *)mock694_ok;\n"
        "    if (wstr_eq(name, L\"waveOutWrite\")) return (void *)mock694_ok;\n"
        "    if (wstr_eq(name, L\"waveOutUnprepareHeader\")) return (void *)mock694_ok;\n"
        "    if (wstr_eq(name, L\"waveOutReset\")) return (void *)mock694_ok;\n"
        "    if (wstr_eq(name, L\"waveOutClose\")) return (void *)mock694_ok;",
    )
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
extern U g_tick;
extern U g_post_cnt694, g_destroy_cnt694;
extern U g_settimer_cnt694, g_settimer_last_id694, g_settimer_last_ms694;

/* Mock CVR tracking exact WaitComplete -> Render ordering */
static U ut694_cvr_wait_cnt, ut694_cvr_ren_cnt, ut694_cvr_seq;
static U ut694_wait_seq, ut694_ren_seq;
static U ut694_surf_hdr[4];
static B ut694_dst_yuv[64u * 64u * 2u];
static int ut694_cvr_lock(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut694_cvr_unlock(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut694_cvr_wait(void *vr) { (void)vr; ut694_cvr_wait_cnt++; ut694_wait_seq = ++ut694_cvr_seq; return 0; }
static int ut694_cvr_ren(void *vr, void *s, U f) { (void)vr; (void)s; (void)f; ut694_cvr_ren_cnt++; ut694_ren_seq = ++ut694_cvr_seq; return 0; }
static int ut694_cvr_create_s(void *vr, void **out, U n) { (void)vr; (void)n; *out = (void *)ut694_surf_hdr; return 0; }
static int ut694_cvr_destroy_s(void *vr, void *s) { (void)vr; (void)s; return 0; }

/* Mock waveOut tracking one-time prepare pool & 1024-frame block coalescing */
static AudRing683 ut694_aud_ring;
static U ut694_w_open_cnt, ut694_w_prep_cnt, ut694_w_unprep_cnt, ut694_w_write_cnt;
static U ut694_w_write_sizes[16];
static U ut694_w_sleep_step;
static U ut694_wave_open(U *dev, U id, void *wfx, U a, U b, U c) {
    (void)id; (void)wfx; (void)a; (void)b; (void)c;
    *dev = 0x3333u;
    ut694_w_open_cnt++;
    return 0u;
}
static U ut694_wave_prep(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    ut694_w_prep_cnt++;
    wh->flags |= 2u; /* WHDR_PREPARED */
    return 0u;
}
static U ut694_wave_unprep(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    ut694_w_unprep_cnt++;
    wh->flags &= ~2u;
    return 0u;
}
static U ut694_wave_write(U h, WaveHdr683 *wh, U sz) {
    (void)h; (void)sz;
    if (!(wh->flags & 2u)) return 33u; /* WAVERR_UNPREPARED */
    if (ut694_w_write_cnt < 16u) ut694_w_write_sizes[ut694_w_write_cnt] = wh->size;
    ut694_w_write_cnt++;
    wh->flags |= 1u; /* immediately mark WHDR_DONE */
    if (ut694_w_write_cnt >= 4u) aud683.stop = 1u;
    return 0u;
}
static U ut694_wave_reset(U h) { (void)h; return 0u; }
static U ut694_wave_close(U h) { (void)h; return 0u; }
static void ut694_aud_sleep(U ms) {
    (void)ms;
    ut694_w_sleep_step++;
    if (ut694_w_sleep_step == 1u) {
        if (ut694_w_write_cnt != 0u) { aud683.failed = 99u; return; }
        static B pcm_frag[1408];
        for (U i = 0u; i < 1408u; i++) pcm_frag[i] = (B)(i & 0x7fu);
        for (U k = 0u; k < 11u; k++) {
            (void)aud683_push(&ut694_aud_ring, AUD683_MEDIA, pcm_frag, 1408u, 48000u, 2u);
        }
    } else if (ut694_w_sleep_step > 40u) {
        aud683.stop = 1u;
    }
}

static VidRing680 ut694_vid_ring;
static U ut694_open_key_fail(U a, const C *b, U c, U d, U *e) {
    (void)a; (void)b; (void)c; (void)d; (void)e; return 2u;
}

unsigned h694_test_all(void) {
    /* 1. Version magic & defaults */
    if (VID680_MAGIC != 0x56363934u) return 1u;
    if (AUD683_MAGIC != 0x41363934u) return 2u;
    if (settings683.videoResMode != 2u) return 3u;
    if (settings683.usbReadSize != 16384u) return 4u;
    if (settings683.asyncDecode != 0u) return 5u;
    if (settings683.autoStartZero != 0u) return 6u;

    /* 2. Fixed ui683_sync_cfg(): videoResMode=3 (400x240) must propagate, >=4 clamps to 0 */
    memset(&ut694_vid_ring, 0, sizeof(ut694_vid_ring));
    ut694_vid_ring.magic = VID680_MAGIC;
    vid680.ring = &ut694_vid_ring;
    settings683.videoResMode = 3u;
    settings683.autoStartZero = 1u;
    settings683.skipDeblock = 0u;
    if (!cfg688_save(&settings683)) return 10u;
    settings683.videoResMode = 0u;
    if (!cfg688_load(&settings683)) return 11u;
    if (settings683.videoResMode != 3u) return 12u;
    ui683_sync_cfg(0);
    if (ut694_vid_ring.cfg687.video_res_mode != 3u) return 13u;
    settings683.videoResMode = 4u;
    ui683_sync_cfg(0);
    if (ut694_vid_ring.cfg687.video_res_mode != 0u) return 14u;
    settings683.videoResMode = 3u;
    ui683_sync_cfg(0);
    if (ut694_vid_ring.cfg687.video_res_mode != 3u) return 15u;
    vid680.ring = 0;

    /* 3. Zero 0x8001 PostMessageW starvation in SW mode */
    memset(&vid680, 0, sizeof(vid680));
    memset(&ut694_vid_ring, 0, sizeof(ut694_vid_ring));
    ut694_vid_ring.magic = VID680_MAGIC;
    ut694_vid_ring.wr_seq = 3u;
    ut694_vid_ring.rd_seq = 0u;
    for (U i = 0u; i < 3u; i++) {
        ut694_vid_ring.slot[i].len = 8u;
        ut694_vid_ring.slot[i].flags = 0u;
    }
    vid680.ring = &ut694_vid_ring;
    vid680.swMode = 1u;
    vid680.hdrOk = 0u;
    g_post_cnt694 = 0u;
    vid680_poll(0x9999u);
    if (ut694_vid_ring.rd_seq != 1u) return 20u;
    if (g_post_cnt694 != 0u) return 21u;
    /* Calling window(0x8001u) must NOT poll video */
    (void)window(0x9999u, 0x8001u, 0u, 0u);
    if (ut694_vid_ring.rd_seq != 1u) return 22u;
    if (g_post_cnt694 != 0u) return 23u;
    vid680.ring = 0;

    /* 4. Local UI Exit & menu gestures exempt from stale cutTick drop */
    memset(&ui681, 0, sizeof(ui681));
    memset(&ut694_vid_ring, 0, sizeof(ut694_vid_ring));
    ut694_vid_ring.magic = VID680_MAGIC;
    ut694_vid_ring.input681.magic = T681_MAGIC;
    ut694_vid_ring.input681.ready = 1u;
    vid680.ring = &ut694_vid_ring;
    vid681Scene = 1u;
    g_tick = 50000u;
    g_destroy_cnt694 = 0u;

    /* 4a. Home Exit with msgTick < cutTick must destroy window with Stale=0 */
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    ui681.focused = 1u;
    ui681.cutValid = 1u;
    ui681.cutTick = 50000u;
    ui681.msgValid = 1u;
    ui681.msgTick = 10000u;
    U exit_lp = (360u << 16) | 600u;
    (void)ui681_input(0x8888u, 0x201u, 0u, exit_lp);
    (void)ui681_input(0x8888u, 0x202u, 0u, exit_lp);
    if (g_destroy_cnt694 != 1u) return 30u;
    if (ut694_vid_ring.input681.v[I681_Stale] != 0u) return 31u;

    /* 4b. Active CarPlay: center tap with msgTick < cutTick MUST be dropped as Stale */
    memset(&vid680, 0, sizeof(vid680));
    vid680.ring = &ut694_vid_ring;
    vid680.flags = V680_F_RENDERED;
    vid680.tornDown = 0u;
    playing = 1u;
    phase = WAIT_PHONE;
    ui681.active = 1u;
    ui681.menuOpen = 0u;
    ui681.page = PAGE683_CARPLAY;
    ui681.focused = 1u;
    ui681.owner = G681_NONE;
    ui681.cutValid = 1u;
    ui681.cutTick = 50000u;
    ui681.msgValid = 1u;
    ui681.msgTick = 10000u;
    U center_lp = (240u << 16) | 300u;
    (void)ui681_input(0x8888u, 0x201u, 0u, center_lp);
    (void)ui681_input(0x8888u, 0x202u, 0u, center_lp);
    if (ut694_vid_ring.input681.v[I681_Stale] != 2u) return 32u;
    if (ui681.menuOpen != 0u) return 33u;

    /* 4c. Active CarPlay: top-right triple-tap with msgTick < cutTick MUST open Quick Menu */
    U corner_lp = (40u << 16) | 740u;
    for (U tap = 0u; tap < 3u; tap++) {
        (void)ui681_input(0x8888u, 0x201u, 0u, corner_lp);
        (void)ui681_input(0x8888u, 0x202u, 0u, corner_lp);
    }
    if (ui681.menuOpen != 1u || ui681.tripleTapMenus != 1u) return 34u;
    if (ut694_vid_ring.input681.v[I681_Stale] != 2u) return 35u;

    /* 4d. Quick Menu Resume with msgTick < cutTick MUST close menu */
    ui681.cutValid = 1u;
    ui681.cutTick = 50000u;
    ui681.msgValid = 1u;
    ui681.msgTick = 10000u;
    U resume_lp = (160u << 16) | 400u;
    (void)ui681_input(0x8888u, 0x201u, 0u, resume_lp);
    (void)ui681_input(0x8888u, 0x202u, 0u, resume_lp);
    if (ui681.menuOpen != 0u) return 36u;
    vid680.ring = 0;

    /* 5. Restored CVR_WaitComplete in SW mode BEFORE CVR_Render */
    memset(&vid680, 0, sizeof(vid680));
    vid680.vr = (void *)0x1234;
    vid680.swMode = 1u;
    vid680.yStride = 32u;
    vid680.uvStride = 16u;
    vid680.cvrCreateSurf = ut694_cvr_create_s;
    vid680.cvrDestroySurf = ut694_cvr_destroy_s;
    vid680.cvrLockSurf = ut694_cvr_lock;
    vid680.cvrUnlockSurf = ut694_cvr_unlock;
    vid680.cvrWait = ut694_cvr_wait;
    vid680.cvrRender = ut694_cvr_ren;
    ut694_surf_hdr[1] = (U)(uintptr_t)ut694_dst_yuv;
    static B srcY[32u * 32u], srcU[16u * 16u], srcV[16u * 16u];
    for (U i = 0u; i < sizeof(srcY); i++) srcY[i] = (B)(i & 0xffu);
    ut694_cvr_wait_cnt = ut694_cvr_ren_cnt = ut694_cvr_seq = ut694_wait_seq = ut694_ren_seq = 0u;
    if (!vid680_copy_planes_to_cvr(srcY, srcU, srcV, 32u, 16u, 32u, 32u)) return 40u;
    if (ut694_cvr_wait_cnt != 1u || ut694_cvr_ren_cnt != 1u) return 41u;
    if (!(ut694_wait_seq > 0u && ut694_wait_seq < ut694_ren_seq)) return 42u;

    /* 6. Audio fixed buffer pool (12x one-time Prepare) + 85.3 ms pre-buffer */
    memset(&aud683, 0, sizeof(aud683));
    memset(&ut694_aud_ring, 0, sizeof(ut694_aud_ring));
    ut694_aud_ring.magic = AUD683_MAGIC;
    ut694_aud_ring.audio_enabled = 1u;
    aud683.ring = &ut694_aud_ring;
    aud683.waveOpen = ut694_wave_open;
    aud683.wavePrepare = ut694_wave_prep;
    aud683.waveUnprepare = ut694_wave_unprep;
    aud683.waveWrite = ut694_wave_write;
    aud683.waveReset = ut694_wave_reset;
    aud683.waveClose = ut694_wave_close;
    aud683.sleepFn = ut694_aud_sleep;
    ut694_w_open_cnt = ut694_w_prep_cnt = ut694_w_unprep_cnt = ut694_w_write_cnt = ut694_w_sleep_step = 0u;
    static B pcm_first[1408];
    for (U i = 0u; i < 1408u; i++) pcm_first[i] = (B)(i & 0x3fu);
    if (!aud683_push(&ut694_aud_ring, AUD683_MEDIA, pcm_first, 1408u, 48000u, 2u)) return 50u;
    (void)aud683_thread_proc(0);
    if (aud683.failed || ut694_w_open_cnt != 1u || ut694_w_prep_cnt != AUD683_BUF_COUNT) return 51u;
    if (ut694_w_unprep_cnt != AUD683_BUF_COUNT || ut694_w_write_cnt != 4u) return 52u;
    for (U i = 0u; i < 4u; i++) {
        if (ut694_w_write_sizes[i] != AUD683_BUF_BYTES) return 53u;
    }

    /* 7. Auto-start 3 s default vs 0 s instant start */
    settings683.autoStartZero = 0u;
    if (!cfg688_save(&settings683)) return 60u;
    pairSaved684 = 1u;
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    ui681.owner = G681_NONE;
    hasReport683 = 0u;
    autoStart684 = 0u;
    g_settimer_cnt694 = g_settimer_last_id694 = g_settimer_last_ms694 = 0u;
    (void)ui681_input(0x8888u, 1u, 0u, 0u);
    if (!autoStart684 || g_settimer_cnt694 != 1u || g_settimer_last_id694 != 5u || g_settimer_last_ms694 != 3000u) return 61u;

    settings683.autoStartZero = 1u;
    if (!cfg688_save(&settings683)) return 62u;
    open_key = ut694_open_key_fail;
    autoStart684 = 0u;
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    hasReport683 = 0u;
    note = 0;
    g_settimer_cnt694 = 0u;
    (void)ui681_input(0x8888u, 1u, 0u, 0u);
    if (autoStart684 != 0u || g_settimer_cnt694 != 0u || note == 0) return 63u;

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
    edge_objs = build_sd694.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap694.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h694_test_all", "-u", "h694_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap694Core(unittest.TestCase):
    def test_unstarve_res400_sync_cuttick_exempt_and_preserved_693(self):
        arm = _build_swap694_elf()
        self.assertEqual(arm.call("h694_test_all"), 0)


class TestReport694AndStage(unittest.TestCase):
    def test_report694_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report694.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report694.VERDICT)
        self.assertIn(report694.VERDICT, pair_check._assess(text, details673=True))

        # 400x240 tier (lwA687Cfg=3,x and lwN687InfoResMode=4)
        sample_400 = [
            re.sub(r"lwN687InfoResMode=\d+", "lwN687InfoResMode=4",
                   re.sub(r"^lwA687Cfg=\d+,", "lwA687Cfg=3,", ln))
            for ln in sample
        ]
        text_400 = "\r\n".join(sample_400) + "\r\n"
        self.assertEqual(pair_check.assess(text_400), report694.VERDICT)
        self.assertIn("resMode=3 infoRes=4", pair_check._assess(text_400, details673=True))

        # Out-of-range resolution modes rejected
        self.assertEqual(pair_check.assess(text_400.replace("lwN687InfoResMode=4", "lwN687InfoResMode=5", 1)), report694.BAD_CODE)
        self.assertEqual(pair_check.assess(re.sub(r"(?m)^lwA687Cfg=3,", "lwA687Cfg=4,", text_400, count=1)), report694.BAD_CODE)

        # Strict version isolation
        self.assertEqual(pair_check.assess(text.replace(report694.HEADER, report693.HEADER)), report693.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report694.HEADER, report692.HEADER)), report692.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report694.HEADER, "CEProbe 6.94 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD694_QA_STAGE")
        if not stage:
            self.skipTest("SD694_QA_STAGE not set")
        exe_h, hlp_h = build_sd694.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)


if __name__ == "__main__":
    unittest.main()
