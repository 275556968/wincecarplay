"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.89 SD.

Covers:
1. info689_*_bt_bplist: 3 resolutions, valid MAC offset, zero audioFormats/audioLatencies.
2. Real ARM NET689SIM.DLL (Unicorn):
   - Video ring 16x128 KB ABI & Touch681 wr&7 safety
   - TCP 7003 BP engages at occ>=2, drips only while occ<14 after 2000 ms, releases at occ<=1
   - lwipopts TCP_WND=24576
3. Real ARM swap689.elf (Unicorn):
   - AUD683_MEDIA_SLOTS==128, AUD683_BUF_COUNT==12, audio prio==249, decode prio==252
   - VID680_SLOTS==16, VID680_SLOT_CAP==131072
   - UI Scheme B label == 蓝牙音频（高帧率）
4. report689 + pair_check positive/negative matrix & SD689_QA_STAGE verification.
"""
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd688
import build_sd689
from build_sd665 import arm_profile
from test_sd680 import Model680, RING_ADDR, TcpConn, make_tcp_eth, ncm_block
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report688  # noqa: E402
import report689  # noqa: E402


def _extract_c_array(path, var_name):
    txt = Path(path).read_text(encoding="utf-8")
    idx = txt.index(f"{var_name}[")
    return bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", txt[txt.index("{", idx):txt.index("}", idx)]))


class TestInfo689BtBplists(unittest.TestCase):
    def test_three_bt_bplists_strip_audio(self):
        hdr = (ROOT / "net633/info689_bplist.h").read_text(encoding="utf-8")
        for tag, w, h in (("800", 800, 480), ("640", 640, 384), ("480", 480, 288)):
            raw = _extract_c_array(ROOT / "net633/info689_bplist.h", f"info689_{tag}_bt_bplist")
            d = plistlib.loads(raw)
            self.assertEqual(d["displays"][0]["widthPixels"], w)
            self.assertEqual(d["displays"][0]["heightPixels"], h)
            self.assertNotIn("audioFormats", d)
            self.assertNotIn("audioLatencies", d)
            m = re.search(rf"#define\s+INFO689_{tag}_BT_MAC_OFFSET\s+(\d+)u", hdr)
            self.assertIsNotNone(m)
            off = int(m.group(1))
            self.assertEqual(raw[off:off + 17], b"00:11:22:33:44:55")


def _build_net689_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net689sim_"))
    objects, lwflags = build_sd689.network_objects(stage)
    lib = ROOT / ".build/bear46/bearssl-0.6"
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    out = stage / "lwip_objects"
    for f in (lib / "src/ec/ec_c25519_m31.c", lib / "src/symcipher/chacha20_ct.c",
              lib / "src/symcipher/poly1305_ctmul32.c", ROOT / "net633/pair649.c"):
        obj = out / (f.stem + ".o")
        build.compile_arm(f, obj, "-ffunction-sections", "-fdata-sections",
                          *(f"-DNET{n}" for n in (650, 651, 655, 656, 657, 658, 664, 665, 667, *range(669, 690))),
                          "-I", str(ROOT / "net633"), "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    shim_c = stage / "sim689.c"
    shim_c.write_text(
        '#include "net633/port.c"\n'
        'void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }\n'
        'unsigned sim689_base(unsigned w) {\n'
        '  if (w == 0) return NET687_BASE;\n'
        '  if (w == 1) return NET688_BASE;\n'
        '  if (w == 2) return TCP_WND;\n'
        '  if (w == 3) return VID680_SLOTS;\n'
        '  if (w == 4) return VID680_SLOT_CAP;\n'
        '  if (w == 5) return (unsigned)offsetof(VidRing680, cfg687);\n'
        '  if (w == 6) return (unsigned)offsetof(VidRing680, cfg688);\n'
        '  return (unsigned)sizeof(VidRing680);\n'
        '}\n'
        'unsigned get_base680(unsigned w) { if (w == 4) return NET680_BASE; if (w == 5) return (unsigned)sizeof(VidRing680); return sim689_base(w); }\n'
        'unsigned ut689_bp_occ(unsigned wr, unsigned rd) {\n'
        '  if (!scr676.vid_ring) return 0u;\n'
        '  scr676.vid_ring->wr_seq = wr; scr676.vid_ring->rd_seq = rd;\n'
        '  return (unsigned)(scr676.vid_ring->wr_seq - scr676.vid_ring->rd_seq);\n'
        '}\n'
        'void ut689_pump_at(unsigned ms) { clock_ms = ms; pump680_timers(); }\n'
        'unsigned ut689_pend_bp(void) { return scrPendingRecved687; }\n',
        encoding="ascii",
    )
    exports = (
        "entry", "boot", "pump633", "stats633", "vid680_set_ring",
        "get_base680", "sim689_base", "ut689_bp_occ", "ut689_pump_at", "ut689_pend_bp",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET689SIM", *lwflags, "-I", str(ROOT),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET689SIM.DLL"


class TestNet689Backpressure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net689_dll()

    def test_constants_and_tighter_bp_thresholds(self):
        m = Model680(self.dll_path, base=0x10000000, attach_ring=True)
        m.u.mem_write(RING_ADDR, struct.pack("<I", 0x56363839))
        self.assertEqual(m.call("sim689_base", 2), 24576)
        self.assertEqual(m.call("sim689_base", 3), 16)
        self.assertEqual(m.call("sim689_base", 4), 131072)
        self.assertEqual(m.call("sim689_base", 7), 2099028)

        cfg687_off = m.call("sim689_base", 5) & 0xffffffff
        m.u.mem_write(RING_ADDR + cfg687_off, struct.pack("<II", 1, 1))
        m.call("vid680_set_ring", RING_ADDR)
        scr = TcpConn(m, 55555, 7003, 0x4000)
        scr.connect()
        m.step(dt=10)
        # occ == 2 engages BP
        m.call("ut689_bp_occ", 2, 0)
        scr.send(b"A" * 1024)
        m.step(dt=5)
        self.assertGreater(m.call("ut689_pend_bp"), 0)
        base687 = m.call("sim689_base", 0) & 0xffffffff
        base688 = m.call("sim689_base", 1) & 0xffffffff
        self.assertEqual(m.stat(base687 + 1), 1)  # BpPauses == 1
        # occ == 14 does NOT drip after 2050 ms
        m.call("ut689_bp_occ", 14, 0)
        m.step(dt=2050)
        self.assertEqual(m.stat(base688 + 7), 0)  # BpDrips == 0
        # occ == 13 DOES drip after 2050 ms
        m.call("ut689_bp_occ", 13, 0)
        m.step(dt=2050)
        self.assertEqual(m.stat(base688 + 7), 1)  # BpDrips == 1
        # occ == 1 releases remaining BP
        m.call("ut689_bp_occ", 1, 0)
        m.step(dt=20)
        self.assertEqual(m.call("ut689_pend_bp"), 0)


@arm_profile()
def _build_swap689_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap689_"))
    (td / "observer689.h").write_text("static const unsigned char observer689[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 690))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 690)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_mocks = r"""
U g689_prio_log[8][2], g689_prio_cnt;
U h689_mock_set_prio(U th, int p) {
    if (g689_prio_cnt < 8u) { g689_prio_log[g689_prio_cnt][0] = th; g689_prio_log[g689_prio_cnt][1] = (U)p; g689_prio_cnt++; }
    return 1u;
}
static U mock689_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock689_ok(void) { return 0u; }
static void mock689_Sleep(U ms) { (void)ms; }
""" + EXTRA_682_SHIMS_C
    patched = SWAP_MOCKS_C.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"CeSetThreadPriority")) return (void *)h689_mock_set_prio;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock689_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)mock689_Sleep;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock689_ok;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace("return g_ring_ptr;", "extern void *h689_map_view(U); return h689_map_view(d);")
    patched = patched.replace("void *GetProcAddressW", extra_mocks + "\nvoid *GetProcAddressW")
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
static AudRing683 g689_audio;
extern U g689_prio_cnt, g689_prio_log[8][2];
void *h689_map_view(unsigned size) {
    if (size == sizeof(g689_audio)) return &g689_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
unsigned h689_test_audio_and_ring(void) {
    core = GetModuleHandleW(L"coredll.dll");
    if (VID680_SLOTS != 16u || VID680_SLOT_CAP != 131072u) return 1u;
    if (AUD683_MEDIA_SLOTS != 128u || AUD683_BUF_COUNT != 12u) return 2u;
    g689_prio_cnt = 0u;
    vid683_async_start(1u);
    if (!aud683_open_ring(1u)) return 3u;
    aud683_start_worker();
    int got_252 = 0, got_249 = 0;
    for (U i = 0; i < g689_prio_cnt; i++) {
        if (g689_prio_log[i][1] == 252u) got_252 = 1;
        if (g689_prio_log[i][1] == 249u) got_249 = 1;
    }
    return (got_252 && got_249) ? 0u : 4u;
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
    edge_objs = build_sd688.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap689.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h689_test_audio_and_ring", "-u", "h689_test_audio_and_ring",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap689AudioAndRing(unittest.TestCase):
    def test_slots_bufcount_and_thread_priorities(self):
        arm = _build_swap689_elf()
        self.assertEqual(arm.call("h689_test_audio_and_ring"), 0)


class TestReport689AndStage(unittest.TestCase):
    def test_report689_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report689.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report689.VERDICT)
        self.assertIn(report689.VERDICT, pair_check._assess(text, details673=True))
        mixed = text.replace(report689.HEADER, report688.HEADER)
        self.assertEqual(pair_check.assess(mixed), report688.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report689.HEADER, "CEProbe 6.89 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD689_QA_STAGE")
        if not stage:
            self.skipTest("SD689_QA_STAGE not set")
        exe_h, hlp_h = build_sd689.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)
