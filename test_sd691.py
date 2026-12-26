"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.91 SD.

Covers:
1. Real ARM live.c (NEXT691) usbSlot688 32-slot atomic reclamation in Unicorn:
   - 20 consecutive sessions x 10 interfaces (200 attach/detach cycles) with zero slot leaks
   - Exact USB_HANDLE reuse across sessions never triggers false usb688_is_closed()
   - Detach during active cached() (IN_CALL -> IN_CALL_CLOSED) is detected by usb688_is_closed(),
     blocks IN_CALL -> ACCEPTED transition, and frees the slot cleanly
   - Extra-interface detach race during registerNotify frees the slot cleanly
2. Real ARM swap691.elf (Unicorn):
   - Default settings683.usbReadSize == 32768 and settings683.asyncDecode == 0 (sync main thread)
   - Ring/audio/priority constants & 6.91 magic numbers intact (VID680_MAGIC=0x56363931,
     AUD683_MAGIC=0x41363931, VID680_SLOTS=16, AUD683_MEDIA_SLOTS=128, AUD683_BUF_COUNT=12)
   - Contiguous-plane vid680_copy_planes_to_cvr fast path produces bit-identical Y/U/V
3. report691 + pair_check positive/negative matrix & SD691_QA_STAGE verification.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd691
from build_sd665 import arm_profile
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report688  # noqa: E402
import report689  # noqa: E402
import report690  # noqa: E402
import report691  # noqa: E402


@arm_profile()
def _build_live691_slot_elf():
    """Compile real driver/iphone/live.c (NEXT688 + NEXT691) into an ARM ELF for Unicorn."""
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="live691_ut_"))
    harness_c = td / "live691_ut.c"
    harness_c.write_text(
        r"""
#include "driver/iphone/live.c"

U InterlockedCompareExchange(volatile U *dest, U exch, U cmp) {
    U old = *dest;
    if (old == cmp) *dest = exch;
    return old;
}
U CreateFileMappingW(U a, void *b, U c, U d, U e, const C *f) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    return 0u;
}
Channel *MapViewOfFile(U a, U b, U c, U d, U e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    return 0;
}
U UnmapViewOfFile(void *a) { (void)a; return 1u; }
U CloseHandle(U a) { (void)a; return 1u; }

static U count_free_slots(void) {
    U n = 0u;
    for (U i = 0u; i < USB688_SLOTS; i++) {
        if (usbSlot688[i].state == USB688_FREE && usbSlot688[i].handle == 0u) n++;
    }
    return n;
}

unsigned ut691_slot_reclaim(void) {
    if (USB688_SLOTS != 32u) return 1u;
    if (count_free_slots() != 32u) return 2u;

    /* 1) 20 consecutive sessions x 10 interfaces = 200 attach/detach cycles (old 6.88-6.90 died at 8) */
    for (U sess = 0u; sess < 20u; sess++) {
        UsbSlot688 *slots[10];
        U base_h = 0x1000u + sess * 0x10u;
        for (U k = 0u; k < 10u; k++) {
            slots[k] = usb688_alloc_slot(base_h + (k >= 3u ? 1u : 0u));
            if (!slots[k]) return 10u + sess;
            if (InterlockedCompareExchange(&slots[k]->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL) {
                return 40u;
            }
        }
        if (count_free_slots() != 22u) return 41u;
        for (U k = 0u; k < 10u; k++) {
            if (usb688_notify(slots[k], USB_CLOSE_DEVICE_687, 0, 0, 0, 0) != 1u) return 42u;
        }
        if (count_free_slots() != 32u) return 43u;
    }

    /* 2) Exact USB_HANDLE reuse across sessions must NEVER trigger false usb688_is_closed() */
    for (U round = 0u; round < 10u; round++) {
        U same_h = 0xCAFE0001u;
        UsbSlot688 *p = usb688_alloc_slot(same_h);
        UsbSlot688 *e1 = usb688_alloc_slot(same_h);
        UsbSlot688 *e2 = usb688_alloc_slot(same_h);
        if (!p || !e1 || !e2) return 50u;
        if (usb688_is_closed(same_h)) return 51u;
        if (InterlockedCompareExchange(&p->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL) return 52u;
        if (InterlockedCompareExchange(&e1->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL) return 53u;
        if (InterlockedCompareExchange(&e2->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL) return 54u;
        usb688_notify(p, USB_CLOSE_DEVICE_687, 0, 0, 0, 0);
        usb688_notify(e1, USB_CLOSE_DEVICE_687, 0, 0, 0, 0);
        usb688_notify(e2, USB_CLOSE_DEVICE_687, 0, 0, 0, 0);
        if (usb688_is_closed(same_h)) return 55u;
        if (count_free_slots() != 32u) return 56u;
    }

    /* 3) Detach firing while cached() is active (IN_CALL -> IN_CALL_CLOSED) */
    {
        U h = 0xCAFE0002u;
        UsbSlot688 *p = usb688_alloc_slot(h);
        if (!p) return 60u;
        if (usb688_is_closed(h)) return 61u;
        if (usb688_notify(p, USB_CLOSE_DEVICE_687, 0, 0, 0, 0) != 1u) return 62u;
        if (!usb688_is_closed(h)) return 63u;
        if (InterlockedCompareExchange(&p->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL_CLOSED) return 64u;
        usb688_free_slot(p);
        if (usb688_is_closed(h)) return 65u;
        if (count_free_slots() != 32u) return 66u;
    }

    /* 4) Non-close notification code must NOT alter slot state */
    {
        U h = 0xCAFE0003u;
        UsbSlot688 *p = usb688_alloc_slot(h);
        if (!p) return 70u;
        if (usb688_notify(p, 99u, 0, 0, 0, 0) != 0u) return 71u;
        if (usb688_is_closed(h)) return 72u;
        if (InterlockedCompareExchange(&p->state, USB688_ACCEPTED, USB688_IN_CALL) != USB688_IN_CALL) return 73u;
        if (usb688_notify(p, USB_CLOSE_DEVICE_687, 0, 0, 0, 0) != 1u) return 74u;
        if (count_free_slots() != 32u) return 75u;
    }

    return 0u;
}
""",
        encoding="ascii",
    )
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 692))))
    obj = td / "live691_ut.o"
    build.compile_arm(
        harness_c, obj,
        *flags, *inc_flags,
        "-I", str(ROOT), "-I", str(ROOT / "driver/iphone"),
        "-ffunction-sections", "-fdata-sections", "-Wno-unused-function",
    )
    elf = td / "live691_ut.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "ut691_slot_reclaim", "-u", "ut691_slot_reclaim",
        str(obj), "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestLive691UsbSlotReclaim(unittest.TestCase):
    def test_32_slot_reclaim_handle_reuse_and_detach_race(self):
        arm = _build_live691_slot_elf()
        self.assertEqual(arm.call("ut691_slot_reclaim"), 0)


@arm_profile()
def _build_swap691_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap691_"))
    (td / "observer691.h").write_text("static const unsigned char observer691[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 692))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 692)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_mocks = r"""
U g691_prio_log[8][2], g691_prio_cnt;
U h691_mock_set_prio(U th, int p) {
    if (g691_prio_cnt < 8u) { g691_prio_log[g691_prio_cnt][0] = th; g691_prio_log[g691_prio_cnt][1] = (U)p; g691_prio_cnt++; }
    return 1u;
}
static U mock691_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock691_ok(void) { return 0u; }
static void mock691_Sleep(U ms) { (void)ms; }
""" + EXTRA_682_SHIMS_C
    patched = SWAP_MOCKS_C.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"CeSetThreadPriority")) return (void *)h691_mock_set_prio;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock691_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)mock691_Sleep;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock691_ok;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace("return g_ring_ptr;", "extern void *h691_map_view(U); return h691_map_view(d);")
    patched = patched.replace("void *GetProcAddressW", extra_mocks + "\nvoid *GetProcAddressW")
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
static AudRing683 g691_audio;
extern U g691_prio_cnt, g691_prio_log[8][2];
void *h691_map_view(unsigned size) {
    if (size == sizeof(g691_audio)) return &g691_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
static unsigned char g691_sy[64 * 32], g691_su[32 * 16], g691_sv[32 * 16];
static unsigned char g691_cvr_buf[64 * 32 + 32 * 16 + 32 * 16];
static void *g691_surf_hdr[4];
static int mock691_create(void *v, void **s, U n) { (void)v; (void)n; *s = g691_surf_hdr; return 0; }
static int mock691_destroy(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock691_lock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock691_unlock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock691_wait(void *v) { (void)v; return 0; }
static int mock691_render(void *v, void *s, U f) { (void)v; (void)s; (void)f; return 0; }
unsigned h691_test_all(void) {
    core = GetModuleHandleW(L"coredll.dll");
    /* Verify 6.91 defaults: sync main-thread compatible mode + 32 KB USB bulk IN */
    if (settings683.usbReadSize != 32768u) return 10u;
    if (settings683.asyncDecode != 0u) return 11u;
    if (settings683.skipDeblock != 1u || settings683.nightMode != 1u) return 12u;
    if (VID680_MAGIC != 0x56363931u || AUD683_MAGIC != 0x41363931u) return 13u;
    if (VID680_SLOTS != 16u || VID680_SLOT_CAP != 131072u) return 1u;
    if (AUD683_MEDIA_SLOTS != 128u || AUD683_BUF_COUNT != 12u) return 2u;
    g691_prio_cnt = 0u;
    if (!aud683_open_ring(1u)) return 3u;
    aud683_start_worker();
    int got_249 = 0;
    for (U i = 0; i < g691_prio_cnt; i++) {
        if (g691_prio_log[i][1] == 249u) got_249 = 1;
    }
    if (!got_249) return 4u;
    for (unsigned i = 0; i < sizeof(g691_sy); i++) g691_sy[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    for (unsigned i = 0; i < sizeof(g691_su); i++) { g691_su[i] = (unsigned char)((i * 13u + 5u) & 0xffu); g691_sv[i] = (unsigned char)((i * 29u + 3u) & 0xffu); }
    g691_surf_hdr[1] = g691_cvr_buf;
    vid680.vr = (void *)1;
    vid680.fbSurf = g691_surf_hdr;
    vid680.yStride = 64u;
    vid680.uvStride = 32u;
    vid680.cvrCreateSurf = mock691_create;
    vid680.cvrDestroySurf = mock691_destroy;
    vid680.cvrLockSurf = mock691_lock;
    vid680.cvrUnlockSurf = mock691_unlock;
    vid680.cvrWait = mock691_wait;
    vid680.cvrRender = mock691_render;
    if (!vid680_copy_planes_to_cvr(g691_sy, g691_su, g691_sv, 64u, 32u, 64u, 32u)) return 5u;
    for (unsigned i = 0; i < sizeof(g691_sy); i++) if (g691_cvr_buf[i] != g691_sy[i]) return 6u;
    for (unsigned i = 0; i < sizeof(g691_su); i++) if (g691_cvr_buf[64 * 32 + i] != g691_su[i] || g691_cvr_buf[64 * 32 + 32 * 16 + i] != g691_sv[i]) return 7u;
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
    edge_objs = build_sd691.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap691.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h691_test_all", "-u", "h691_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap691DefaultsAndRing(unittest.TestCase):
    def test_defaults_ring_and_fast_blit(self):
        arm = _build_swap691_elf()
        self.assertEqual(arm.call("h691_test_all"), 0)


class TestReport691AndStage(unittest.TestCase):
    def test_report691_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report691.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report691.VERDICT)
        self.assertIn(report691.VERDICT, pair_check._assess(text, details673=True))
        self.assertEqual(pair_check.assess(text.replace(report691.HEADER, report690.HEADER)), report690.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report691.HEADER, report689.HEADER)), report689.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report691.HEADER, report688.HEADER)), report688.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report691.HEADER, "CEProbe 6.91 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD691_QA_STAGE")
        if not stage:
            self.skipTest("SD691_QA_STAGE not set")
        exe_h, hlp_h = build_sd691.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)
