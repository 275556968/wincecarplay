"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.90 SD.

Covers:
1. ARMv5TE Unicorn edge264 EDGE264_OPT690 (-O3):
   - Strictly ARMv5TE-only (check_armv5te_only passes)
   - 0-byte Y/U/V bit-exact equality vs 6.88/6.89 baseline (EDGE264_SCALAR_ARMV5 -O2)
     on real High@L3.1 4-frame streams at 800x480, 640x384, and 480x288 (db=0 & db=1)
   - Instruction-count speedup verified across all 3 resolutions
2. Real ARM NET690SIM.DLL (Unicorn):
   - lwipopts TCP_WND == 32768, VID680_SLOTS == 16, VID680_SLOT_CAP == 131072
   - Smooth TCP 7003 BP: occ==4 does NOT pause; occ==5 pauses; occ==14 does NOT drip;
     occ==13 drips after 2000 ms; occ==4 holds; occ==3 releases
3. Real ARM swap690.elf (Unicorn):
   - Ring/audio/priority constants intact (VID680_SLOTS==16, AUD683_MEDIA_SLOTS==128,
     AUD683_BUF_COUNT==12, audio prio==249, decode prio==252)
   - Contiguous-plane vid680_copy_planes_to_cvr fast path produces bit-identical Y/U/V
4. report690 + pair_check positive/negative matrix & SD690_QA_STAGE verification.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd688
import build_sd690
from build_sd665 import arm_profile
from test_sd680 import Model680, RING_ADDR, TcpConn, _make_high_l31_sample, _split_annexb_nals
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd688 import _build_edge_bench_elf, _run_edge_elf

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report688  # noqa: E402
import report689  # noqa: E402
import report690  # noqa: E402


class TestEdge264Opt690(unittest.TestCase):
    def test_armv5te_bit_exact_and_speedup(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264_690_ut_"))
        base_objs = build_sd688.edge264_objects(td / "base689")
        opt_objs = build_sd690.edge264_objects(td / "opt690")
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
            base_elf = _build_edge_bench_elf(td, base_objs, rt_ut, w, h, nframes, f"b689_{w}x{h}")
            opt_elf = _build_edge_bench_elf(td, opt_objs, rt_ut, w, h, nframes, f"o690_{w}x{h}")
            for db in (0, 1):
                c_base, yuv_base = _run_edge_elf(base_elf, blob, w, h, nframes, db)
                c_opt, yuv_opt = _run_edge_elf(opt_elf, blob, w, h, nframes, db)
                self.assertEqual(yuv_opt, yuv_base, f"Y/U/V mismatch vs 6.89 at {w}x{h} db={db}")
                if db == 0:
                    self.assertEqual(yuv_opt, ref_yuv, f"Y/U/V mismatch vs FFmpeg at {w}x{h} db=0")
                pct = (c_base - c_opt) * 100.0 / c_base
                print(f"[6.90 edge264] {w}x{h} db={db}: base={c_base:,} opt690={c_opt:,} delta={pct:+.2f}%", flush=True)
                self.assertLess(c_opt, c_base, f"Expected instruction reduction at {w}x{h} db={db}")


def _build_net690_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net690sim_"))
    objects, lwflags = build_sd690.network_objects(stage)
    lib = ROOT / ".build/bear46/bearssl-0.6"
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    out = stage / "lwip_objects"
    for f in (lib / "src/ec/ec_c25519_m31.c", lib / "src/symcipher/chacha20_ct.c",
              lib / "src/symcipher/poly1305_ctmul32.c", ROOT / "net633/pair649.c"):
        obj = out / (f.stem + ".o")
        build.compile_arm(f, obj, "-ffunction-sections", "-fdata-sections",
                          *(f"-DNET{n}" for n in (650, 651, 655, 656, 657, 658, 664, 665, 667, *range(669, 691))),
                          "-I", str(ROOT / "net633"), "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    shim_c = stage / "sim690.c"
    shim_c.write_text(
        '#include "net633/port.c"\n'
        'void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }\n'
        'unsigned sim690_base(unsigned w) {\n'
        '  if (w == 0) return NET687_BASE;\n'
        '  if (w == 1) return NET688_BASE;\n'
        '  if (w == 2) return TCP_WND;\n'
        '  if (w == 3) return VID680_SLOTS;\n'
        '  if (w == 4) return VID680_SLOT_CAP;\n'
        '  if (w == 5) return (unsigned)offsetof(VidRing680, cfg687);\n'
        '  if (w == 6) return (unsigned)offsetof(VidRing680, cfg688);\n'
        '  return (unsigned)sizeof(VidRing680);\n'
        '}\n'
        'unsigned get_base680(unsigned w) { if (w == 4) return NET680_BASE; if (w == 5) return (unsigned)sizeof(VidRing680); return sim690_base(w); }\n'
        'unsigned ut690_bp_occ(unsigned wr, unsigned rd) {\n'
        '  if (!scr676.vid_ring) return 0u;\n'
        '  scr676.vid_ring->wr_seq = wr; scr676.vid_ring->rd_seq = rd;\n'
        '  return (unsigned)(scr676.vid_ring->wr_seq - scr676.vid_ring->rd_seq);\n'
        '}\n'
        'unsigned ut690_pend_bp(void) { return scrPendingRecved687; }\n',
        encoding="ascii",
    )
    exports = (
        "entry", "boot", "pump633", "stats633", "vid680_set_ring",
        "get_base680", "sim690_base", "ut690_bp_occ", "ut690_pend_bp",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET690SIM", *lwflags, "-I", str(ROOT),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET690SIM.DLL"


class TestNet690SmoothBackpressure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net690_dll()

    def test_constants_and_smooth_bp_thresholds(self):
        m = Model680(self.dll_path, base=0x10000000, attach_ring=True)
        m.u.mem_write(RING_ADDR, struct.pack("<I", 0x56363930))
        self.assertEqual(m.call("sim690_base", 2), 32768)
        self.assertEqual(m.call("sim690_base", 3), 16)
        self.assertEqual(m.call("sim690_base", 4), 131072)
        self.assertEqual(m.call("sim690_base", 7), 2099028)

        cfg687_off = m.call("sim690_base", 5) & 0xffffffff
        m.u.mem_write(RING_ADDR + cfg687_off, struct.pack("<II", 1, 1))
        m.call("vid680_set_ring", RING_ADDR)
        scr = TcpConn(m, 55555, 7003, 0x4000)
        scr.connect()
        m.step(dt=10)
        base687 = m.call("sim690_base", 0) & 0xffffffff
        base688 = m.call("sim690_base", 1) & 0xffffffff

        # occ == 4 does NOT engage BP (smoother than 6.89's occ>=2)
        m.call("ut690_bp_occ", 4, 0)
        scr.send(b"A" * 1024)
        m.step(dt=5)
        self.assertEqual(m.call("ut690_pend_bp"), 0)
        self.assertEqual(m.stat(base687 + 1), 0)  # BpPauses == 0

        # occ == 5 DOES engage BP (send 8192 B so 4096 B drip still leaves 4096 B held)
        m.call("ut690_bp_occ", 5, 0)
        scr.send(b"B" * 8192)
        m.step(dt=5)
        self.assertGreater(m.call("ut690_pend_bp"), 0)
        self.assertEqual(m.stat(base687 + 1), 1)  # BpPauses == 1

        # occ == 14 does NOT drip after 2050 ms
        m.call("ut690_bp_occ", 14, 0)
        m.step(dt=2050)
        self.assertEqual(m.stat(base688 + 7), 0)  # BpDrips == 0

        # occ == 13 DOES drip after 2050 ms
        m.call("ut690_bp_occ", 13, 0)
        m.step(dt=2050)
        self.assertEqual(m.stat(base688 + 7), 1)  # BpDrips == 1

        # occ == 4 still holds BP (release threshold is occ <= 3)
        m.call("ut690_bp_occ", 4, 0)
        m.step(dt=20)
        self.assertGreater(m.call("ut690_pend_bp"), 0)

        # occ == 3 releases remaining BP
        m.call("ut690_bp_occ", 3, 0)
        m.step(dt=20)
        self.assertEqual(m.call("ut690_pend_bp"), 0)


@arm_profile()
def _build_swap690_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap690_"))
    (td / "observer690.h").write_text("static const unsigned char observer690[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 691))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 691)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_mocks = r"""
U g690_prio_log[8][2], g690_prio_cnt;
U h690_mock_set_prio(U th, int p) {
    if (g690_prio_cnt < 8u) { g690_prio_log[g690_prio_cnt][0] = th; g690_prio_log[g690_prio_cnt][1] = (U)p; g690_prio_cnt++; }
    return 1u;
}
static U mock690_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock690_ok(void) { return 0u; }
static void mock690_Sleep(U ms) { (void)ms; }
""" + EXTRA_682_SHIMS_C
    patched = SWAP_MOCKS_C.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"CeSetThreadPriority")) return (void *)h690_mock_set_prio;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock690_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)mock690_Sleep;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock690_ok;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace("return g_ring_ptr;", "extern void *h690_map_view(U); return h690_map_view(d);")
    patched = patched.replace("void *GetProcAddressW", extra_mocks + "\nvoid *GetProcAddressW")
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
static AudRing683 g690_audio;
extern U g690_prio_cnt, g690_prio_log[8][2];
void *h690_map_view(unsigned size) {
    if (size == sizeof(g690_audio)) return &g690_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
static unsigned char g690_sy[64 * 32], g690_su[32 * 16], g690_sv[32 * 16];
static unsigned char g690_cvr_buf[64 * 32 + 32 * 16 + 32 * 16];
static void *g690_surf_hdr[4];
static int mock690_create(void *v, void **s, U n) { (void)v; (void)n; *s = g690_surf_hdr; return 0; }
static int mock690_destroy(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock690_lock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock690_unlock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock690_wait(void *v) { (void)v; return 0; }
static int mock690_render(void *v, void *s, U f) { (void)v; (void)s; (void)f; return 0; }
unsigned h690_test_all(void) {
    core = GetModuleHandleW(L"coredll.dll");
    if (VID680_SLOTS != 16u || VID680_SLOT_CAP != 131072u) return 1u;
    if (AUD683_MEDIA_SLOTS != 128u || AUD683_BUF_COUNT != 12u) return 2u;
    g690_prio_cnt = 0u;
    vid683_async_start(1u);
    if (!aud683_open_ring(1u)) return 3u;
    aud683_start_worker();
    int got_252 = 0, got_249 = 0;
    for (U i = 0; i < g690_prio_cnt; i++) {
        if (g690_prio_log[i][1] == 252u) got_252 = 1;
        if (g690_prio_log[i][1] == 249u) got_249 = 1;
    }
    if (!got_252 || !got_249) return 4u;
    for (unsigned i = 0; i < sizeof(g690_sy); i++) g690_sy[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    for (unsigned i = 0; i < sizeof(g690_su); i++) { g690_su[i] = (unsigned char)((i * 13u + 5u) & 0xffu); g690_sv[i] = (unsigned char)((i * 29u + 3u) & 0xffu); }
    g690_surf_hdr[1] = g690_cvr_buf;
    vid680.vr = (void *)1;
    vid680.fbSurf = g690_surf_hdr;
    vid680.yStride = 64u;
    vid680.uvStride = 32u;
    vid680.cvrCreateSurf = mock690_create;
    vid680.cvrDestroySurf = mock690_destroy;
    vid680.cvrLockSurf = mock690_lock;
    vid680.cvrUnlockSurf = mock690_unlock;
    vid680.cvrWait = mock690_wait;
    vid680.cvrRender = mock690_render;
    if (!vid680_copy_planes_to_cvr(g690_sy, g690_su, g690_sv, 64u, 32u, 64u, 32u)) return 5u;
    for (unsigned i = 0; i < sizeof(g690_sy); i++) if (g690_cvr_buf[i] != g690_sy[i]) return 6u;
    for (unsigned i = 0; i < sizeof(g690_su); i++) if (g690_cvr_buf[64 * 32 + i] != g690_su[i] || g690_cvr_buf[64 * 32 + 32 * 16 + i] != g690_sv[i]) return 7u;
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
    edge_objs = build_sd690.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap690.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h690_test_all", "-u", "h690_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap690FastBlitAndRing(unittest.TestCase):
    def test_ring_priorities_and_contiguous_copy(self):
        arm = _build_swap690_elf()
        self.assertEqual(arm.call("h690_test_all"), 0)


class TestReport690AndStage(unittest.TestCase):
    def test_report690_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report690.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report690.VERDICT)
        self.assertIn(report690.VERDICT, pair_check._assess(text, details673=True))
        mixed89 = text.replace(report690.HEADER, report689.HEADER)
        self.assertEqual(pair_check.assess(mixed89), report689.VERDICT)
        mixed88 = text.replace(report690.HEADER, report688.HEADER)
        self.assertEqual(pair_check.assess(mixed88), report688.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report690.HEADER, "CEProbe 6.90 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD690_QA_STAGE")
        if not stage:
            self.skipTest("SD690_QA_STAGE not set")
        exe_h, hlp_h = build_sd690.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)
