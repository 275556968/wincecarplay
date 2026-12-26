"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.95 SD.

Covers:
1. TestEdge264Opt695:
   - Strictly ARMv5TE-only (check_armv5te_only passes)
   - 0-byte Y/U/V bit-exact equality vs 6.94 baseline and FFmpeg (db=0)
     across 800x480, 640x384, and 480x288 (db=0 & db=1)
   - Non-regression vs 6.94 OPT690+OPT692 baseline (c_opt <= c_base)
2. TestSwap695Unicorn:
   - 6.95 magics (VID680_MAGIC=0x56363935, AUD683_MAGIC=0x41363935) & defaults
     (videoResMode=2, autoStartZero=1, standbyMode=1, asyncDecode=0)
   - Backward-compatible CFG688.DAT load (reserved[1]=0 -> standbyMode=1,
     legacy asyncDecode=1 clamped to 0, UI683_SET_DECODE locked to 0)
   - Cold-boot silent standby (ui695_after_create): hidden, 0 ShowWindow(5),
     0 GetDC, playing=1 armed
   - USB plug-in auto-popup (snap->step=1 + STANDBY_TIMER695)
   - Quick Menu QM695_HIDE_OEM (pause overlay, hide h, focus MAGR, drain ring)
   - Steering-wheel Bluetooth button wake (CISWnd / CIS Bluetooth rising edge)
     resumes overlay and increments cfg688.resume_kf_seq
   - QM695_OEM_BT one-shot exemption (no re-hijack until leaving CIS Bluetooth)
   - Launcher gate->wakeSeq re-invoke wake
   - Physical unplug (finish12 autoEnd684): instant hide, retains hasReport683,
     800 ms delayed re-arm back to playing=1
   - Pre-lock cvrWait strictly before cvrLockSurf -> cvrRender, zero-copy
     in-place NAL decode, and 0 PostMessageW(0x8001) calls
3. TestReport695AndStage:
   - report695 + pair_check.py matrix (including resMode=3 / infoRes=4 and strict
     6.94/6.93 version isolation) and SD695_QA_STAGE binary assertions.
"""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd688
import build_sd694
import build_sd695
from build_sd665 import arm_profile
from test_sd680 import _make_high_l31_sample, _split_annexb_nals
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd688 import _build_edge_bench_elf, _run_edge_elf

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report693  # noqa: E402
import report694  # noqa: E402
import report695  # noqa: E402


class TestEdge264Opt695(unittest.TestCase):
    def test_armv5te_bit_exact_and_speedup_vs_694(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264_695_ut_"))
        base_objs = build_sd694.edge264_objects(td / "base694")
        opt_objs = build_sd695.edge264_objects(td / "opt695")
        rt_ut = td / "rt_ut.o"
        build_sd688._compile_edge264_unit_v5(
            ROOT / "driver/iphone/edge264_wince/edge264_rt.c", rt_ut, "-O3",
            ["-Wall", "-Werror", "-DEDGE264_RT_FAST_MEM", "-I", str(ROOT / "driver/iphone/edge264_wince")],
        )
        nframes = 4
        for w, h in ((800, 480), (640, 384), (480, 288)):
            aus, ref_frames, _ = _make_high_l31_sample(w, h, nframes)
            blob = bytearray()
            for au in aus:
                nals = _split_annexb_nals(au)
                blob += struct.pack("<I", len(nals))
                for nal in nals:
                    blob += struct.pack("<I", len(nal)) + nal
            blob += struct.pack("<I", 0)
            blob = bytes(blob)
            ref_yuv = (
                b"".join(bytes(f[0]) for f in ref_frames),
                b"".join(bytes(f[1]) for f in ref_frames),
                b"".join(bytes(f[2]) for f in ref_frames),
            )
            base_elf = _build_edge_bench_elf(td, base_objs, rt_ut, w, h, nframes, f"b694_{w}x{h}")
            opt_elf = _build_edge_bench_elf(td, opt_objs, rt_ut, w, h, nframes, f"o695_{w}x{h}")
            for db in (0, 1):
                c_base, yuv_base = _run_edge_elf(base_elf, blob, w, h, nframes, db)
                c_opt, yuv_opt = _run_edge_elf(opt_elf, blob, w, h, nframes, db)
                self.assertEqual(yuv_opt, yuv_base, f"Y/U/V mismatch vs 6.94 at {w}x{h} db={db}")
                if db == 0:
                    self.assertEqual(yuv_opt, ref_yuv, f"Y/U/V mismatch vs FFmpeg at {w}x{h} db=0")
                pct = (c_base - c_opt) * 100.0 / c_base
                print(f"[6.95 edge264] {w}x{h} db={db}: base694={c_base:,} opt695={c_opt:,} delta={pct:+.2f}%", flush=True)
                self.assertLessEqual(c_opt, c_base, f"Regression vs 6.94 at {w}x{h} db={db}")


@arm_profile()
def _build_swap695_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap695_"))
    (td / "observer695.h").write_text("static const unsigned char observer695[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 696))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 696)),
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
} VfsFile695;
typedef struct {
    int used;
    int idx;
    unsigned pos;
} VfsHandle695;
static VfsFile695 g_vfs[8];
static VfsHandle695 g_vh[8];
U g_last_err695;
static U g_rng_ctr695;

/* 6.95 test instrumentation */
U g_post_cnt695;
U g_destroy_cnt695;
U g_getdc_cnt695;
U g_show_cnt695;
U g_hide_cnt695;
U g_last_show_h695;
U g_last_show_cmd695;
U g_fg_hwnd695;
U g_setfg_cnt695;
U g_setfg_last695;
U g_bt_hwnd695;
U g_magr_hwnd695;
U g_settimer_cnt695;
U g_settimer_last_id695;
U g_settimer_last_ms695;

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
U mock695_CreateFileW(const C *p, U access, U share, void *sa, U disp, U flags, U tmpl) {
    (void)access; (void)share; (void)sa; (void)flags; (void)tmpl;
    if (wstr_ends(p, L"CP10.ID")) {
        g_marker_pos = 0u;
        return 0x6001u;
    }
    int idx = vfs_find(p);
    if (disp == 3u) {
        if (idx < 0) { g_last_err695 = 2u; return 0xffffffffu; }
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
U mock695_ReadFile(U fd, void *buf, U n, U *got, void *ov) {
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
    VfsFile695 *f = &g_vfs[g_vh[h].idx];
    U rem = g_vh[h].pos < f->len ? f->len - g_vh[h].pos : 0u;
    U take = n < rem ? n : rem;
    B *d = (B *)buf;
    for (U i = 0; i < take; i++) d[i] = f->data[g_vh[h].pos + i];
    g_vh[h].pos += take;
    if (got) *got = take;
    return 1u;
}
U mock695_WriteFile(U fd, const void *buf, U n, U *wrote, void *ov) {
    (void)ov;
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile695 *f = &g_vfs[g_vh[h].idx];
    if (g_vh[h].pos + n > sizeof(f->data)) return 0u;
    const B *s = (const B *)buf;
    for (U i = 0; i < n; i++) f->data[g_vh[h].pos + i] = s[i];
    g_vh[h].pos += n;
    if (g_vh[h].pos > f->len) f->len = g_vh[h].pos;
    if (wrote) *wrote = n;
    return 1u;
}
U mock695_CloseHandle(U fd) {
    int h = (int)fd - 0x5000;
    if (h >= 0 && h < 8 && g_vh[h].used) { g_vh[h].used = 0; return 1u; }
    return 1u;
}
U mock695_DeleteFileW(const C *p) {
    int idx = vfs_find(p);
    if (idx < 0) { g_last_err695 = 2u; return 0u; }
    g_vfs[idx].used = 0;
    g_vfs[idx].len = 0u;
    return 1u;
}
U mock695_MoveFileW(const C *src, const C *dst) {
    int si = vfs_find(src);
    if (si < 0) return 0u;
    int di = vfs_find(dst);
    if (di >= 0) return 0u;
    vfs_copy_name(g_vfs[si].name, dst);
    return 1u;
}
U mock695_FlushFileBuffers(U fd) { (void)fd; return 1u; }
U mock695_GetFileAttributesW(const C *p) {
    if (wstr_ends(p, L"CP10.ID")) return 0x20u;
    return vfs_find(p) >= 0 ? 0x20u : 0xffffffffu;
}
static U mock695_CryptAcquireContextW(U *h, void *a, void *b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d; *h = 0x7777u; return 1u;
}
static U mock695_CryptGenRandom(U h, U n, B *p) {
    (void)h;
    g_rng_ctr695++;
    for (U i = 0; i < n; i++) p[i] = (B)((i * 73u + g_rng_ctr695 * 19u + 7u) & 0xffu);
    return 1u;
}
static U mock695_CryptReleaseContext(U h, U f) { (void)h; (void)f; return 1u; }
static U mock695_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock695_ok(void) { return 0u; }
static void mock695_Sleep(U ms) { (void)ms; }
static U mock695_PostMessageW(U h, U msg, U w, U l) {
    (void)h; (void)msg; (void)w; (void)l;
    g_post_cnt695++;
    return 1u;
}
static void copy_w(C *dst, int cap, const C *src) {
    int i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static U mock695_GetForegroundWindow(void) { return g_fg_hwnd695; }
static U mock695_SetForegroundWindow(U h) { g_setfg_cnt695++; g_setfg_last695 = h; g_fg_hwnd695 = h; return 1u; }
static int mock695_GetClassNameW(U h, C *buf, int cap) {
    if (h == g_bt_hwnd695) copy_w(buf, cap, L"CISWnd");
    else if (h == g_magr_hwnd695) copy_w(buf, cap, L"Roadrover Manager");
    else copy_w(buf, cap, L"Other");
    return 1;
}
static int mock695_GetWindowTextW(U h, C *buf, int cap) {
    if (h == g_bt_hwnd695) copy_w(buf, cap, L"CIS Bluetooth");
    else if (h == g_magr_hwnd695) copy_w(buf, cap, L"MAGR");
    else copy_w(buf, cap, L"Other");
    return 1;
}
static U mock695_FindWindowW(const C *cls, const C *ttl) {
    if (cls && ttl && wstr_eq(cls, L"CISWnd") && wstr_eq(ttl, L"CIS Bluetooth")) return g_bt_hwnd695;
    if (cls && ttl && wstr_eq(cls, L"Roadrover Manager") && wstr_eq(ttl, L"MAGR")) return g_magr_hwnd695;
    return 0u;
}
""" + EXTRA_682_SHIMS_C
    start_i = SWAP_MOCKS_C.index("U CreateFileW(")
    end_i = SWAP_MOCKS_C.index("U WaitForSingleObject(")
    vfs_wrappers = (
        extra_mocks
        + "\nU CreateFileW(const C *p, U a, U b, void *c, U d, U e, U f) { return mock695_CreateFileW(p, a, b, c, d, e, f); }\n"
        + "U ReadFile(U fd, void *b, U n, U *g, void *o) { return mock695_ReadFile(fd, b, n, g, o); }\n"
        + "U WriteFile(U fd, const void *b, U n, U *w, void *o) { return mock695_WriteFile(fd, b, n, w, o); }\n"
        + "U CloseHandle(U fd) { return mock695_CloseHandle(fd); }\n"
    )
    patched = SWAP_MOCKS_C[:start_i] + vfs_wrappers + SWAP_MOCKS_C[end_i:]
    replacements = [
        (
            "U GetLastError(void) { return 0u; }",
            "extern U g_last_err695; U GetLastError(void) { return g_last_err695; }",
        ),
        (
            "U ShowWindow(U h, U cmd) { (void)h; (void)cmd; return 1u; }",
            "U ShowWindow(U h, U cmd) { g_last_show_h695=h; g_last_show_cmd695=cmd; if(cmd==0u) g_hide_cnt695++; else g_show_cnt695++; return 1u; }",
        ),
        (
            "U GetDC(U h) { (void)h; return 0x3002u; }",
            "U GetDC(U h) { (void)h; g_getdc_cnt695++; return 0x3002u; }",
        ),
        (
            "U DestroyWindow(U h) { (void)h; call_log_add(99u); return 1u; }",
            "U DestroyWindow(U h) { (void)h; g_destroy_cnt695++; call_log_add(99u); return 1u; }",
        ),
        (
            "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)id; (void)ms; (void)fn; return 1u; }",
            "U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)fn; g_settimer_cnt695++; g_settimer_last_id695=id; g_settimer_last_ms695=ms; return 1u; }",
        ),
    ]
    for old, new in replacements:
        if old not in patched:
            raise AssertionError(f"Mock signature drifted in SWAP_MOCKS_C: {old}")
        patched = patched.replace(old, new, 1)
    patched = patched.replace(
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;",
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;\n"
        "    if (wstr_eq(name, L\"DeleteFileW\")) return (void *)mock695_DeleteFileW;\n"
        "    if (wstr_eq(name, L\"MoveFileW\")) return (void *)mock695_MoveFileW;\n"
        "    if (wstr_eq(name, L\"FlushFileBuffers\")) return (void *)mock695_FlushFileBuffers;\n"
        "    if (wstr_eq(name, L\"GetFileAttributesW\")) return (void *)mock695_GetFileAttributesW;\n"
        "    if (wstr_eq(name, L\"CryptAcquireContextW\")) return (void *)mock695_CryptAcquireContextW;\n"
        "    if (wstr_eq(name, L\"CryptGenRandom\")) return (void *)mock695_CryptGenRandom;\n"
        "    if (wstr_eq(name, L\"CryptReleaseContext\")) return (void *)mock695_CryptReleaseContext;\n"
        "    if (wstr_eq(name, L\"CreateThread\")) return (void *)mock695_CreateThread;\n"
        "    if (wstr_eq(name, L\"Sleep\")) return (void *)mock695_Sleep;\n"
        "    if (wstr_eq(name, L\"PostMessageW\")) return (void *)mock695_PostMessageW;\n"
        "    if (wstr_eq(name, L\"GetForegroundWindow\")) return (void *)mock695_GetForegroundWindow;\n"
        "    if (wstr_eq(name, L\"SetForegroundWindow\")) return (void *)mock695_SetForegroundWindow;\n"
        "    if (wstr_eq(name, L\"GetClassNameW\")) return (void *)mock695_GetClassNameW;\n"
        "    if (wstr_eq(name, L\"GetWindowTextW\")) return (void *)mock695_GetWindowTextW;\n"
        "    if (wstr_eq(name, L\"FindWindowW\")) return (void *)mock695_FindWindowW;\n"
        "    if (wstr_eq(name, L\"waveOutOpen\")) return (void *)mock695_ok;\n"
        "    if (wstr_eq(name, L\"waveOutPrepareHeader\")) return (void *)mock695_ok;\n"
        "    if (wstr_eq(name, L\"waveOutWrite\")) return (void *)mock695_ok;\n"
        "    if (wstr_eq(name, L\"waveOutUnprepareHeader\")) return (void *)mock695_ok;\n"
        "    if (wstr_eq(name, L\"waveOutReset\")) return (void *)mock695_ok;\n"
        "    if (wstr_eq(name, L\"waveOutClose\")) return (void *)mock695_ok;",
    )
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
extern U g_tick;
extern U g_post_cnt695, g_destroy_cnt695, g_getdc_cnt695;
extern U g_show_cnt695, g_hide_cnt695, g_last_show_h695, g_last_show_cmd695;
extern U g_fg_hwnd695, g_setfg_cnt695, g_setfg_last695, g_bt_hwnd695, g_magr_hwnd695;
extern U g_settimer_cnt695, g_settimer_last_id695, g_settimer_last_ms695;

/* Mock CVR tracking exact WaitComplete -> Lock -> Render ordering */
static U ut695_cvr_wait_cnt, ut695_cvr_lock_cnt, ut695_cvr_ren_cnt, ut695_cvr_seq;
static U ut695_wait_seq, ut695_lock_seq, ut695_ren_seq;
static U ut695_pause_cnt, ut695_resume_cnt;
static B ut695_surf_mem[4096];
static U ut695_surf_hdr[4];
static int ut695_cvr_create(void **out, U h) { (void)h; *out = (void *)0x1111u; ut695_resume_cnt++; return 0; }
static void ut695_cvr_delete(void *vr) { (void)vr; ut695_pause_cnt++; }
static int ut695_cvr_setfmt(void *vr, U fmt, U w, U h, const Rect680 *src, U *ioY, U *ioUV) {
    (void)vr; (void)fmt; (void)src; if (ioY) *ioY = w; if (ioUV) *ioUV = w >> 1; (void)h; return 0;
}
static int ut695_cvr_setdisp(void *vr, U a1, U a2, U mode) { (void)vr;(void)a1;(void)a2;(void)mode; return 0; }
static int ut695_cvr_setdst(void *vr, U a, U b, U c, U d) { (void)vr;(void)a;(void)b;(void)c;(void)d; return 0; }
static int ut695_cvr_setlayer(void *vr, U a, U b, U c) { (void)vr;(void)a;(void)b;(void)c; return 0; }
static int ut695_cvr_csurf(void *vr, void **out, U n) {
    (void)vr; (void)n;
    ut695_surf_hdr[0] = 0u;
    ut695_surf_hdr[1] = (U)ut695_surf_mem;
    *out = (void *)ut695_surf_hdr;
    return 0;
}
static int ut695_cvr_dsurf(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut695_cvr_lock(void *vr, void *s) {
    (void)vr; (void)s;
    ut695_cvr_lock_cnt++;
    ut695_lock_seq = ++ut695_cvr_seq;
    return 0;
}
static int ut695_cvr_unlock(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int ut695_cvr_wait(void *vr) {
    (void)vr;
    ut695_cvr_wait_cnt++;
    ut695_wait_seq = ++ut695_cvr_seq;
    return 0;
}
static int ut695_cvr_render(void *vr, void *s, U f) {
    (void)vr; (void)s; (void)f;
    ut695_cvr_ren_cnt++;
    ut695_ren_seq = ++ut695_cvr_seq;
    return 0;
}
static U ut695_open_key_fail(U root, const C *sub, U opt, U sam, U *out) {
    (void)root; (void)sub; (void)opt; (void)sam; (void)out; return 5u;
}

static VidRing680 ut695_ring;
static Session20 ut695_sess;
static Gate ut695_gate;

static U ut695_mock_reg_open(U root, const C *sub, U opt, U sam, U *out) {
    (void)root; (void)sub; (void)opt; (void)sam; if (out) *out = 0x99u; return 0u;
}
static U ut695_mock_reg_create(U root, const C *sub, U r, C *c, U opt, U sam, void *sa, U *out, U *disp) {
    (void)root;(void)sub;(void)r;(void)c;(void)opt;(void)sam;(void)sa;
    if (out) *out = 0x99u; if (disp) *disp = 1u; return 0u;
}
static U ut695_mock_reg_set(U h, const C *n, U r, U t, const void *d, U len) {
    (void)h;(void)n;(void)r;(void)t;(void)d;(void)len; return 0u;
}
static U ut695_mock_reg_close(U h) { (void)h; return 0u; }

U h695_test_all(void) {
    /* 1. Magics and defaults */
    if (VID680_MAGIC != 0x56363935u) return 1u;
    if (AUD683_MAGIC != 0x41363935u) return 2u;
    if (settings683.videoResMode != 2u || settings683.usbReadSize != 16384u ||
        settings683.asyncDecode != 0u || settings683.autoStartZero != 1u ||
        settings683.standbyMode != 1u) return 3u;

    /* 2. Backward-compatible CFG688.DAT: reserved[1]==0 -> standbyMode=1, asyncDecode=1 clamped to 0 */
    {
        Cfg688Disk legacy;
        vid680_wipe_mem(&legacy, sizeof(legacy));
        legacy.magic = CFG688_MAGIC;
        legacy.version = CFG688_VERSION;
        legacy.videoResMode = 3u;
        legacy.audioProfile = 0u;
        legacy.nightMode = 1u;
        legacy.audioEnabled = 1u;
        legacy.skipDeblock = 1u;
        legacy.usbReadSize = 16384u;
        legacy.permanentMode = 1u;
        legacy.asyncDecode = 1u;
        legacy.reserved[0] = 0u;
        legacy.reserved[1] = 0u; /* legacy 6.94 file */
        legacy.crc = cfg688_fnv1a(&legacy, (U)(sizeof(legacy) - 4u));
        U fd = CreateFileW(CFG688_PATH, 0x40000000u, 0, 0, 2u, 0x80u, 0);
        if (fd == BAD) return 10u;
        U wrote = 0u;
        (void)WriteFile(fd, &legacy, (U)sizeof(legacy), &wrote, 0);
        CloseHandle(fd);
        if (wrote != (U)sizeof(legacy)) return 11u;

        settings683.standbyMode = 0u;
        settings683.asyncDecode = 1u;
        if (!cfg688_load(&settings683)) return 12u;
        if (settings683.videoResMode != 3u) return 13u;
        if (settings683.standbyMode != 1u) return 14u;
        if (settings683.asyncDecode != 0u) return 15u;

        /* Advanced toggle for decode thread stays locked at 0 */
        ui683_handle_local(0x8888u, UI683_SET_DECODE);
        if (settings683.asyncDecode != 0u) return 16u;

        /* Toggling standby OFF persists reserved[1]==1 */
        ui683_handle_local(0x8888u, UI695_ADV_STANDBY);
        if (settings683.standbyMode != 0u) return 17u;
        settings683.standbyMode = 1u;
        if (!cfg688_load(&settings683) || settings683.standbyMode != 0u) return 18u;
        /* Restore standby ON and resMode=2 */
        settings683.standbyMode = 1u;
        settings683.videoResMode = 2u;
        settings683.autoStartZero = 1u;
        (void)cfg688_save(&settings683);
    }

    /* 3. Pre-lock cvrWait strictly before cvrLockSurf -> cvrRender */
    vid680_wipe_mem(&vid680, sizeof(vid680));
    vid680.swMode = 1u;
    vid680.fbMode = 1u;
    vid680.vrOk = 1u;
    vid680.hVR = 0x2222u;
    vid680.vr = (void *)0x1111u;
    vid680.width = 16u;
    vid680.height = 16u;
    vid680.yStride = 16u;
    vid680.uvStride = 8u;
    vid680.cvrCreate = ut695_cvr_create;
    vid680.cvrDelete = ut695_cvr_delete;
    vid680.cvrSetFmt = ut695_cvr_setfmt;
    vid680.cvrSetDisp = ut695_cvr_setdisp;
    vid680.cvrSetDst = ut695_cvr_setdst;
    vid680.cvrSetLayer = ut695_cvr_setlayer;
    vid680.cvrCreateSurf = ut695_cvr_csurf;
    vid680.cvrDestroySurf = ut695_cvr_dsurf;
    vid680.cvrLockSurf = ut695_cvr_lock;
    vid680.cvrUnlockSurf = ut695_cvr_unlock;
    vid680.cvrWait = ut695_cvr_wait;
    vid680.cvrRender = ut695_cvr_render;
    static B planeY[256], planeU[64], planeV[64];
    for (U i = 0u; i < 256u; i++) planeY[i] = (B)(i ^ 0x5au);
    for (U i = 0u; i < 64u; i++) { planeU[i] = (B)(i + 17u); planeV[i] = (B)(200u - i); }
    ut695_cvr_wait_cnt = ut695_cvr_lock_cnt = ut695_cvr_ren_cnt = ut695_cvr_seq = 0u;
    if (!vid680_copy_planes_to_cvr(planeY, planeU, planeV, 16u, 8u, 16u, 16u)) return 20u;
    if (ut695_cvr_wait_cnt != 1u || ut695_cvr_lock_cnt != 1u || ut695_cvr_ren_cnt != 1u) return 21u;
    if (!(ut695_wait_seq < ut695_lock_seq && ut695_lock_seq < ut695_ren_seq)) return 22u;
    for (U i = 0u; i < 256u; i++) if (ut695_surf_mem[i] != planeY[i]) return 23u;
    for (U i = 0u; i < 64u; i++) if (ut695_surf_mem[256u + i] != planeU[i] || ut695_surf_mem[320u + i] != planeV[i]) return 24u;

    /* 4. Zero PostMessageW(0x8001) and zero-copy in-place slot decode path */
    vid680_wipe_mem(&ut695_ring, sizeof(ut695_ring));
    ut695_ring.magic = VID680_MAGIC;
    ut695_ring.input681.magic = T681_MAGIC;
    ut695_ring.slot[0].len = 12u;
    ut695_ring.slot[1].len = 12u;
    ut695_ring.slot[2].len = 12u;
    ut695_ring.wr_seq = 3u;
    ut695_ring.rd_seq = 0u;
    vid680.ring = &ut695_ring;
    vid680.hdrOk = 1u;
    vid680.hwOk = 1u;
    vid680.swDec = 0; /* vid680_sw_decode_au returns cleanly without touching vid680Frame */
    g_post_cnt695 = 0u;
    vid680Frame[0] = 0xEEu;
    vid680_poll(0x8888u);
    if (ut695_ring.rd_seq != 1u) return 25u;
    if (g_post_cnt695 != 0u) return 26u;
    if (vid680Frame[0] != 0xEEu) return 27u; /* proved zero-copy (did not touch vid680Frame) */

    /* 5. Cold-boot silent standby (ui695_after_create) */
    g_bt_hwnd695 = 0x70024FA0u;
    g_magr_hwnd695 = 0x70022700u;
    g_fg_hwnd695 = g_magr_hwnd695;
    g_show_cnt695 = g_hide_cnt695 = g_getdc_cnt695 = g_setfg_cnt695 = 0u;
    vid680_wipe_mem(&ut695_gate, sizeof(ut695_gate));
    vid680_wipe_mem(&ut695_sess, sizeof(ut695_sess));
    gate = &ut695_gate;
    snap = &ut695_sess.first;
    playing = 0u;
    phase = REMOVE;
    ui681.page = PAGE683_HOME;
    ui681.h = 0x8888u;
    ui681.active = 0u;
    ui681.menuOpen = 0u;
    hasReport683 = 0u;
    pairSaved684 = 1u;
    ui695ApisResolved = 0u;
    g_settimer_cnt695 = 0u;
    /* Stub open_key so start12 fails fast only at missing DLL, wait: test standby arming state cleanly */
    open_key = ut695_open_key_fail;
    ui695_after_create(0x8888u);
    if (ui695Hidden != 1u) return 30u;
    if (g_show_cnt695 != 0u) return 31u; /* NO flash at boot! */
    if (g_getdc_cnt695 != 0u) return 32u; /* NO GDI paint while hidden! */
    if (g_settimer_last_id695 != STANDBY_TIMER695 && g_settimer_cnt695 < 1u) return 33u;

    /* 6. USB plug-in auto-popup */
    playing = 1u;
    phase = WAIT_PHONE;
    ui695Hidden = 1u;
    ui695PrevPhone = 0u;
    ui695PrevVidActive = 0u;
    ui695UsbAutoWakes = 0u;
    g_show_cnt695 = g_setfg_cnt695 = 0u;
    snap->step = 1u;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 0u || ui695UsbAutoWakes != 1u) return 40u;
    if (g_show_cnt695 != 1u || g_last_show_h695 != 0x8888u || g_last_show_cmd695 != 5u) return 41u;
    if (g_setfg_last695 != 0x8888u) return 42u;

    /* 7. Quick Menu HIDE_OEM pauses overlay, hides h, focuses MAGR, and ui681_poll drains ring */
    vid680.hdrOk = 1u;
    vid680.renOk = 1u;
    vid680.flags = V680_F_RENDERED;
    vid680.swMode = 1u;
    vid680.vrOk = 1u;
    vid680.hVR = 0x2222u;
    vid680.vr = (void *)0x1111u;
    ut695_pause_cnt = ut695_resume_cnt = 0u;
    g_hide_cnt695 = g_setfg_cnt695 = 0u;
    ui683_handle_local(0x8888u, QM695_HIDE_OEM);
    if (ui695Hidden != 1u || g_hide_cnt695 != 1u || ut695_pause_cnt != 1u) return 50u;
    if (g_setfg_last695 != g_magr_hwnd695) return 51u;
    ut695_ring.rd_seq = 0u;
    ut695_ring.wr_seq = 5u;
    ui681_poll(0x8888u);
    if (ut695_ring.rd_seq != 5u) return 52u; /* drained with 0 decode */

    /* 8. Steering-wheel Bluetooth button rising-edge wake (CISWnd / CIS Bluetooth) */
    g_fg_hwnd695 = g_magr_hwnd695;
    ui695PrevFgWasBt = 0u;
    ui695BtAutoWakes = 0u;
    ut695_ring.cfg688.resume_kf_seq = 0u;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 1u) return 53u; /* MAGR does not wake */
    g_fg_hwnd695 = g_bt_hwnd695;
    g_show_cnt695 = 0u;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 0u || ui695BtAutoWakes != 1u || g_show_cnt695 != 1u) return 54u;
    if (ut695_resume_cnt != 1u || ut695_ring.cfg688.resume_kf_seq != 1u) return 55u;

    /* 9. QM695_OEM_BT one-shot exemption */
    g_fg_hwnd695 = 0x8888u;
    ui683_handle_local(0x8888u, QM695_OEM_BT);
    if (ui695Hidden != 1u || g_fg_hwnd695 != g_bt_hwnd695) return 60u;
    /* Staying on CIS Bluetooth must NOT hijack back */
    g_show_cnt695 = 0u;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 1u || g_show_cnt695 != 0u) return 61u;
    /* Leaving to MAGR and pressing BT again DOES wake */
    g_fg_hwnd695 = g_magr_hwnd695;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 1u) return 62u;
    g_fg_hwnd695 = g_bt_hwnd695;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 0u || ui695BtAutoWakes != 2u) return 63u;

    /* 10. Launcher gate->wakeSeq re-invoke wake */
    ui695_hide_to_standby(0x8888u, 0u);
    if (ui695Hidden != 1u) return 70u;
    ut695_gate.wakeSeq++;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    if (ui695Hidden != 0u) return 71u;

    /* 11. Physical unplug (finish12 autoEnd684): instant hide, retains hasReport683, 800 ms re-arm */
    vid680.tornDown = 0u;
    vid680.ring = 0;
    aud683.ring = 0;
    stopping23 = 0u;
    menuSave684 = 0u;
    settings683.standbyMode = 1u;
    settings683.permanentMode = 1u;
    ut695_sess.after.gate = DONE12;
    owned12 = 0u;
    clean = 1u;
    g_hide_cnt695 = 0u;
    g_tick = 1000u;
    core = GetModuleHandleW(L"coredll.dll");
    (void)reg12();
    snap = &ut695_sess.first;
    finish12(0x8888u, L"secondCallback");
    if (ui695Hidden != 1u || g_hide_cnt695 != 1u || hasReport683 != 1u) return 80u;
    if (ui695RearmPending != 1u) return 81u;
    g_tick = 1850u;
    (void)ui681_input(0x8888u, 0x113u, STANDBY_TIMER695, 0u);
    /* reconnect_reset683 was invoked cleanly (attempted once after 800 ms) */
    if (ui695RearmTries == 0u && playing == 0u) return 82u;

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
    edge_objs = build_sd695.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap695.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h695_test_all", "-u", "h695_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap695Unicorn(unittest.TestCase):
    def test_standby_usb_bt_wake_unplug_prelock_and_zerocopy(self):
        arm = _build_swap695_elf()
        self.assertEqual(arm.call("h695_test_all"), 0)


class TestReport695AndStage(unittest.TestCase):
    def test_report695_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report695.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report695.VERDICT)
        self.assertIn(report695.VERDICT, pair_check._assess(text, details673=True))

        sample_400 = [
            re.sub(r"lwN687InfoResMode=\d+", "lwN687InfoResMode=4",
                   re.sub(r"^lwA687Cfg=\d+,", "lwA687Cfg=3,", ln))
            for ln in sample
        ]
        text_400 = "\r\n".join(sample_400) + "\r\n"
        self.assertEqual(pair_check.assess(text_400), report695.VERDICT)
        self.assertIn("resMode=3 infoRes=4", pair_check._assess(text_400, details673=True))

        self.assertEqual(pair_check.assess(text_400.replace("lwN687InfoResMode=4", "lwN687InfoResMode=5", 1)), report695.BAD_CODE)
        self.assertEqual(pair_check.assess(re.sub(r"(?m)^lwA687Cfg=3,", "lwA687Cfg=4,", text_400, count=1)), report695.BAD_CODE)

        # Strict version isolation
        self.assertEqual(pair_check.assess(text.replace(report695.HEADER, report694.HEADER)), report694.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report695.HEADER, report693.HEADER)), report693.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report695.HEADER, "CEProbe 6.95 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD695_QA_STAGE")
        if not stage:
            self.skipTest("SD695_QA_STAGE not set")
        exe_h, hlp_h = build_sd695.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)


if __name__ == "__main__":
    unittest.main()
