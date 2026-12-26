"""ARMv4T Unicorn + report parser verification for 6.79 H.264 HW decode & DirectDraw overlay pipeline."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

import build

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report676  # noqa: E402

HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#define BAD 0xffffffffu

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int v, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)v;
    return dst;
}

static int wstr_eq(const C *a, const C *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == 0 && *b == 0;
}

/* Mock WinCE APIs & OEM DLLs for deterministic ARMv4T verification */
static U g_tick = 1000;
static U g_fail_load_at = 0;
static U g_load_calls = 0;
static U g_log[64];
static U g_log_n = 0;
static U g_proc_calls = 0;
static U g_last_y_stride = 0, g_last_uv_stride = 0, g_last_dst_w = 0, g_last_dst_h = 0;
static void *g_mock_vr = (void *)0x55AA0001u;
static void *g_mock_dec = (void *)0x55AA0002u;
static void *g_mock_surf = (void *)0x55AA0003u;

static void log_ev(U id) {
    if (g_log_n < 64u) g_log[g_log_n++] = id;
}

static void field(const C *s, U n) { (void)s; (void)n; }
static void add(const C *s) { (void)s; }
static U GetTickCount(void) { g_tick += 3u; return g_tick; }

#include "net633/vid679_ring.h"
static VidRing679 g_ring_storage;
static U g_ring_mapped = 0;

static U CreateFileMappingW(U a, void *b, U c, U d, U e, const C *name) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    if (!wstr_eq(name, VID679_MAP)) return 0;
    return 0x1001u;
}
static void *MapViewOfFile(U h, U a, U b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d;
    if (h != 0x1001u) return 0;
    g_ring_mapped = 1u;
    return &g_ring_storage;
}
static U UnmapViewOfFile(void *p) {
    if (p == &g_ring_storage) g_ring_mapped = 0u;
    return 1u;
}
static U CloseHandle(U h) { (void)h; return 1u; }

static U mock_LoadLibraryW(const C *path) {
    g_load_calls++;
    if (g_fail_load_at && g_load_calls == g_fail_load_at) return 0;
    if (wstr_eq(path, L"\\StaticStore\\I9\\BHVidRenderer.dll")) { log_ev(1); return 0x2001u; }
    if (wstr_eq(path, L"\\StaticStore\\I9\\BHSurfMgr.dll")) { log_ev(2); return 0x2002u; }
    if (wstr_eq(path, L"\\StaticStore\\I9\\Filters\\h264decdll.dll")) { log_ev(3); return 0x2003u; }
    return 0;
}
static U mock_FreeLibrary(U h) {
    if (h == 0x2003u) log_ev(33);
    else if (h == 0x2002u) log_ev(32);
    else if (h == 0x2001u) log_ev(31);
    return 1u;
}
static void *find(const C *name) {
    if (wstr_eq(name, L"LoadLibraryW")) return (void *)mock_LoadLibraryW;
    if (wstr_eq(name, L"FreeLibrary")) return (void *)mock_FreeLibrary;
    return 0;
}

typedef struct {
    U field0, width, height;
    const B *inBuf;
    U inLen;
    void *outSurf;
} MockParam;

typedef struct { int l, t, r, b; } MockRect;

static int mock_cvr_create(void **out, U hwnd) { (void)hwnd; log_ev(10); *out = g_mock_vr; return 0; }
static int mock_cvr_delete(void *vr) { (void)vr; log_ev(24); return 0; }
static int mock_cvr_setfmt(void *vr, U fmt, U w, U h, const MockRect *src, U *y, U *uv) {
    (void)vr; (void)fmt; (void)w; (void)h; (void)src;
    log_ev(14);
    g_last_y_stride = *y; g_last_uv_stride = *uv;
    return 0;
}
static int mock_cvr_setdisp(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; log_ev(15); return 0; }
static int mock_cvr_setdst(void *vr, U x, U y, U w, U h) {
    (void)vr; (void)x; (void)y;
    log_ev(16);
    g_last_dst_w = w; g_last_dst_h = h;
    return 0;
}
static int mock_cvr_setlayer(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; log_ev(17); return 0; }
static int mock_cvr_wait(void *vr) { (void)vr; log_ev(20); return 0; }

static int mock_bsm_init(void *vr) { (void)vr; log_ev(11); return 0; }
static int mock_bsm_deinit(void) { log_ev(23); return 0; }
static int mock_bsm_out(void *surf, U flags) { (void)surf; (void)flags; log_ev(21); return 0; }

static void *mock_h264_open(U a, U b, U c) { (void)a; (void)b; log_ev(12); return (c == 1u) ? g_mock_dec : 0; }
static int mock_h264_hdr(void *ctx, MockParam *p) {
    (void)ctx;
    log_ev(13);
    /* Verify Annex-B start code 00 00 00 01 */
    if (!p->inBuf || p->inLen < 4u || p->inBuf[0] != 0 || p->inBuf[1] != 0 || p->inBuf[2] != 0 || p->inBuf[3] != 1)
        return -1;
    p->width = 800u;
    p->height = 480u;
    return 0;
}
static int mock_h264_proc(void *ctx, MockParam *p) {
    (void)ctx;
    g_proc_calls++;
    log_ev(18);
    if (g_proc_calls == 1u) {
        /* First call simulates rc == -11 partial consumption (e.g. SPS+PPS consumed, IDR remains) */
        p->inLen = (p->inLen > 8u) ? 8u : p->inLen;
        p->outSurf = 0;
        return -11;
    }
    p->outSurf = g_mock_surf;
    return 0;
}
static int mock_h264_close(void *ctx) { (void)ctx; log_ev(22); return 0; }

static void *GetProcAddressW(U h, const C *name) {
    if (h == 0x2001u) {
        if (wstr_eq(name, L"CVR_CreateVideoRender")) return (void *)mock_cvr_create;
        if (wstr_eq(name, L"CVR_DeleteVideoRender")) return (void *)mock_cvr_delete;
        if (wstr_eq(name, L"CVR_SetVideoFormat")) return (void *)mock_cvr_setfmt;
        if (wstr_eq(name, L"CVR_SetDisplayMode")) return (void *)mock_cvr_setdisp;
        if (wstr_eq(name, L"CVR_SetDstRect")) return (void *)mock_cvr_setdst;
        if (wstr_eq(name, L"CVR_SetRenderLayer")) return (void *)mock_cvr_setlayer;
        if (wstr_eq(name, L"CVR_WaitComplete")) return (void *)mock_cvr_wait;
    } else if (h == 0x2002u) {
        if (wstr_eq(name, L"BSM_Init")) return (void *)mock_bsm_init;
        if (wstr_eq(name, L"BSM_DeInit")) return (void *)mock_bsm_deinit;
        if (wstr_eq(name, L"BSM_OutputSurf")) return (void *)mock_bsm_out;
    } else if (h == 0x2003u) {
        if (wstr_eq(name, L"h264_dec_open")) return (void *)mock_h264_open;
        if (wstr_eq(name, L"h264_dec_header")) return (void *)mock_h264_hdr;
        if (wstr_eq(name, L"h264_dec_process")) return (void *)mock_h264_proc;
        if (wstr_eq(name, L"h264_dec_close")) return (void *)mock_h264_close;
    }
    return 0;
}

#include "driver/iphone/vid679.h"

uint32_t harness_entry(uint32_t op, uint32_t a1, uint32_t a2, uint32_t a3) {
    if (op == 0) {
        g_tick = 1000u; g_fail_load_at = a1; g_load_calls = 0; g_log_n = 0; g_proc_calls = 0;
        g_last_y_stride = g_last_uv_stride = g_last_dst_w = g_last_dst_h = 0;
        return (uint32_t)vid679_open_ring();
    }
    if (op == 1) {
        /* a1 = sps ptr, a2 = sps_len | (pps_len<<16), a3 = pps ptr */
        vid679_store_sps_pps(&g_ring_storage, (const uint8_t *)a1, a2 & 0xffffu,
                             (const uint8_t *)a3, (a2 >> 16) & 0xffffu);
        return 1u;
    }
    if (op == 2) {
        /* a1 = avcc ptr, a2 = len, a3 = nal_len_size | (is_idr<<8) */
        return vid679_push_avcc(&g_ring_storage, (const uint8_t *)a1, a2, a3 & 0xffu, (a3 >> 8) & 1u);
    }
    if (op == 3) {
        vid679_poll(0x9001u);
        return 1u;
    }
    if (op == 4) {
        vid679_teardown();
        return 1u;
    }
    if (op == 5) {
        switch (a1) {
            case 0: return vid679.flags;
            case 1: return vid679.ringOk;
            case 2: return vid679.pushed;
            case 3: return vid679.dropFull;
            case 4: return vid679.dropBig;
            case 5: return vid679.badNal;
            case 6: return vid679.hwInit;
            case 7: return vid679.initErr;
            case 8: return vid679.width;
            case 9: return vid679.height;
            case 10: return vid679.decOk;
            case 11: return vid679.decErr;
            case 12: return vid679.renOk;
            case 13: return vid679.renErr;
            case 14: return vid679.waitIdr;
            case 15: return g_log_n;
            case 16: return g_last_y_stride;
            case 17: return g_last_uv_stride;
            case 18: return g_last_dst_w;
            case 19: return g_last_dst_h;
            case 20: return g_ring_storage.pushed;
            case 21: return g_ring_storage.dropped_full;
            case 22: return g_ring_storage.bad_nal;
            case 23: return g_ring_storage.slot[a2 & 3u].len;
            case 24: return g_ring_storage.slot[a2 & 3u].flags;
            case 25: {
                U nz = 0;
                for (U i = 0; i < sizeof(vid679Frame); i++) if (vid679Frame[i]) nz++;
                for (U i = 0; i < VID679_SLOTS; i++)
                    for (U j = 0; j < 256u; j++) if (g_ring_storage.slot[i].data[j]) nz++;
                return nz;
            }
        }
    }
    if (op == 6) {
        return a1 < g_log_n ? g_log[a1] : 0xffffffffu;
    }
    if (op == 7) {
        /* Copy slot[a1].data[0..a2) to buffer a3 */
        memcpy((void *)a3, g_ring_storage.slot[a1 & 3u].data, a2);
        return g_ring_storage.slot[a1 & 3u].len;
    }
    if (op == 8) {
        vid679_report();
        return (uint32_t)vid679_active();
    }
    return 0;
}
'''


def _build_arm_harness():
    td = Path(tempfile.mkdtemp(prefix="vid679_ut_"))
    c_path = td / "harness.c"
    c_path.write_text(HARNESS_C, encoding="utf-8")
    obj = td / "harness.o"
    elf = td / "harness.elf"
    build.compile_arm(
        c_path, obj,
        "-O2", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
        "-I", str(ROOT), "-I", str(ROOT / "net633"),
    )
    subprocess.run(
        [str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
         "-e", "harness_entry", str(obj), "-o", str(elf)],
        check=True,
    )
    return elf.read_bytes(), td


class ArmHarness:
    STACK = 0x00780000
    SCRATCH = 0x00600000
    STOP_LR = 0x007F0000

    def __init__(self, elf_bytes):
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(0x00000000, 0x00900000)
        e_phoff = struct.unpack_from("<I", elf_bytes, 28)[0]
        e_phentsize = struct.unpack_from("<H", elf_bytes, 42)[0]
        e_phnum = struct.unpack_from("<H", elf_bytes, 44)[0]
        self.entry = struct.unpack_from("<I", elf_bytes, 24)[0]
        for i in range(e_phnum):
            p_type, p_off, p_vaddr, _, p_filesz, p_memsz, _, _ = struct.unpack_from(
                "<IIIIIIII", elf_bytes, e_phoff + i * e_phentsize
            )
            if p_type == 1:
                self.mu.mem_write(p_vaddr, elf_bytes[p_off:p_off + p_filesz])
                if p_memsz > p_filesz:
                    self.mu.mem_write(p_vaddr + p_filesz, b"\x00" * (p_memsz - p_filesz))

    def call(self, op, a1=0, a2=0, a3=0):
        self.mu.reg_write(UC_ARM_REG_SP, self.STACK)
        self.mu.reg_write(UC_ARM_REG_LR, self.STOP_LR)
        self.mu.reg_write(UC_ARM_REG_R0, op & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R1, a1 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R2, a2 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R3, a3 & 0xffffffff)
        self.mu.emu_start(self.entry, self.STOP_LR)
        return self.mu.reg_read(UC_ARM_REG_R0)

    def write_bytes(self, offset, data):
        addr = self.SCRATCH + offset
        self.mu.mem_write(addr, data)
        return addr

    def read_bytes(self, offset, length):
        return bytes(self.mu.mem_read(self.SCRATCH + offset, length))


class TestVid679(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image, cls.td = _build_arm_harness()

    def test_ring_avcc_to_annexb_and_drops(self):
        h = ArmHarness(self.image)
        self.assertEqual(h.call(0, 0), 1)
        sps = bytes([0x67, 0x64, 0x00, 0x1F, 0xAA, 0xBB])
        pps = bytes([0x68, 0xEE, 0x3C, 0x80])
        p_sps = h.write_bytes(0, sps)
        p_pps = h.write_bytes(64, pps)
        h.call(1, p_sps, len(sps) | (len(pps) << 16), p_pps)

        # IDR frame in AVCC (4-byte big-endian length prefix)
        idr_nal = bytes([0x65, 0x88, 0x84, 0x21, 0x11])
        avcc_idr = struct.pack(">I", len(idr_nal)) + idr_nal
        p_idr = h.write_bytes(128, avcc_idr)
        out_len = h.call(2, p_idr, len(avcc_idr), 4 | (1 << 8))
        expect_idr = b"\x00\x00\x00\x01" + sps + b"\x00\x00\x00\x01" + pps + b"\x00\x00\x00\x01" + idr_nal
        self.assertEqual(out_len, len(expect_idr))
        self.assertEqual(h.call(5, 24, 0), 1)  # VID679_SLOT_IDR
        dst = self.SCRATCH + 1024 if hasattr(self, "SCRATCH") else ArmHarness.SCRATCH + 1024
        h.call(7, 0, len(expect_idr), dst)
        self.assertEqual(h.read_bytes(1024, len(expect_idr)), expect_idr)

        # P-frame in AVCC -> no duplicate SPS/PPS
        p_nal = bytes([0x41, 0x9A, 0x22, 0x33])
        avcc_p = struct.pack(">I", len(p_nal)) + p_nal
        p_pf = h.write_bytes(256, avcc_p)
        out_p = h.call(2, p_pf, len(avcc_p), 4)
        expect_p = b"\x00\x00\x00\x01" + p_nal
        self.assertEqual(out_p, len(expect_p))
        self.assertEqual(h.call(5, 24, 1), 0)  # non-IDR
        h.call(7, 1, len(expect_p), dst)
        self.assertEqual(h.read_bytes(1024, len(expect_p)), expect_p)

        # Fill remaining 2 slots, then 5th frame drops as dropped_full
        self.assertEqual(h.call(2, p_pf, len(avcc_p), 4), len(expect_p))
        self.assertEqual(h.call(2, p_pf, len(avcc_p), 4), len(expect_p))
        self.assertEqual(h.call(2, p_pf, len(avcc_p), 4), 0)
        self.assertEqual(h.call(5, 20), 4)  # pushed
        self.assertEqual(h.call(5, 21), 1)  # dropped_full

        # Bad AVCC length (after consuming 1 slot)
        h.call(3)  # drains 2 slots
        bad_avcc = struct.pack(">I", 99) + b"\x41\x01"
        p_bad = h.write_bytes(512, bad_avcc)
        self.assertEqual(h.call(2, p_bad, len(bad_avcc), 4), 0)
        self.assertEqual(h.call(5, 22), 1)  # bad_nal

    def test_consumer_hw_decode_overlay_and_reverse_teardown(self):
        h = ArmHarness(self.image)
        self.assertEqual(h.call(0, 0), 1)
        sps = bytes([0x67, 0x64, 0x00, 0x1F, 0xAA, 0xBB])
        pps = bytes([0x68, 0xEE, 0x3C, 0x80])
        p_sps = h.write_bytes(0, sps)
        p_pps = h.write_bytes(64, pps)
        h.call(1, p_sps, len(sps) | (len(pps) << 16), p_pps)

        # 1. Non-IDR before IDR -> waitIdr=1, no HW init yet
        p_nal = bytes([0x41, 0x9A, 0x22, 0x33])
        avcc_p = struct.pack(">I", len(p_nal)) + p_nal
        p_pf = h.write_bytes(128, avcc_p)
        self.assertGreater(h.call(2, p_pf, len(avcc_p), 4), 0)
        h.call(3)
        self.assertEqual(h.call(5, 14), 1)  # waitIdr
        self.assertEqual(h.call(5, 6), 0)   # hwInit still 0
        self.assertEqual(h.call(5, 15), 0)  # zero OEM calls yet

        # 2. Push IDR + P-frame -> single poll drains both frames
        idr_nal = bytes([0x65, 0x88, 0x84, 0x21, 0x11, 0x22, 0x33, 0x44])
        avcc_idr = struct.pack(">I", len(idr_nal)) + idr_nal
        p_idr = h.write_bytes(256, avcc_idr)
        self.assertGreater(h.call(2, p_idr, len(avcc_idr), 4 | (1 << 8)), 0)
        self.assertGreater(h.call(2, p_pf, len(avcc_p), 4), 0)
        h.call(3)

        self.assertEqual(h.call(5, 6), 1)      # hwInit
        self.assertEqual(h.call(5, 7), 0)      # initErr
        self.assertEqual(h.call(5, 8), 800)    # width
        self.assertEqual(h.call(5, 9), 480)    # height
        self.assertEqual(h.call(5, 16), 800)   # yStride
        self.assertEqual(h.call(5, 17), 400)   # uvStride
        self.assertEqual(h.call(5, 18), 0x3F800000)  # dstW = 1.0f
        self.assertEqual(h.call(5, 19), 0x3F800000)  # dstH = 1.0f
        # IDR did 2 dec calls (rc=-11 then rc=0+outSurf), P-frame did 1 dec call (rc=0+outSurf)
        self.assertEqual(h.call(5, 10), 3)     # decOk
        self.assertEqual(h.call(5, 11), 0)     # decErr
        self.assertEqual(h.call(5, 12), 2)     # renOk
        self.assertEqual(h.call(5, 13), 0)     # renErr

        # 3. Teardown -> exact reverse order + full RAM wipe
        h.call(4)
        n = h.call(5, 15)
        log = [h.call(6, i) for i in range(n)]
        # Init order: Load VR(1), BSM(2), H264(3) -> Create(10) -> BSM_Init(11) -> Open(12)
        # -> Header(13) -> SetFmt(14) -> SetDisp(15) -> SetDst(16) -> SetLayer(17)
        # -> Proc1(18,-11) -> Proc2(18,0) -> Wait(20) -> OutputSurf(21)
        # -> Proc3(18,0) -> Wait(20) -> OutputSurf(21)
        # -> Teardown: Wait(20) -> Close(22) -> BSM_DeInit(23) -> Delete(24) -> Free H264(33), BSM(32), VR(31)
        self.assertEqual(
            log,
            [1, 2, 3, 10, 11, 12, 13, 14, 15, 16, 17, 18, 18, 20, 21, 18, 20, 21, 20, 22, 23, 24, 33, 32, 31],
        )
        self.assertEqual(h.call(5, 0), 0x1F)   # all 5 flags set (ring|hw|hdr|ren|teardown)
        self.assertEqual(h.call(5, 2), 3)      # pushed latched into vid679.pushed
        self.assertEqual(h.call(5, 25), 0)     # RAM wiped clean

    def test_consumer_dll_load_failure_cleans_partial(self):
        h = ArmHarness(self.image)
        self.assertEqual(h.call(0, 3), 1)  # fail 3rd LoadLibraryW (h264decdll.dll)
        idr_nal = bytes([0x65, 0x88, 0x84, 0x21])
        avcc_idr = struct.pack(">I", len(idr_nal)) + idr_nal
        p_idr = h.write_bytes(0, avcc_idr)
        self.assertGreater(h.call(2, p_idr, len(avcc_idr), 4 | (1 << 8)), 0)
        h.call(3)
        self.assertEqual(h.call(5, 6), 0)  # hwInit=0
        self.assertEqual(h.call(5, 7), 6)  # initErr=6 (h264decdll load failed)
        n = h.call(5, 15)
        log = [h.call(6, i) for i in range(n)]
        # Loaded VR(1), BSM(2), failed H264 -> Freed BSM(32), VR(31) in reverse order
        self.assertEqual(log, [1, 2, 32, 31])

    def test_report_679_and_qm87_regression(self):
        qm87 = ROOT / "reports/A4L/QM87.TXT"
        self.assertTrue(qm87.exists())
        raw = qm87.read_bytes().decode("utf-16")
        out87 = pair_check._assess(raw, details673=True)
        self.assertTrue(out87.startswith("SD678_CMD_VIEWAREA_90S"), out87)

        lines = raw.splitlines()
        self.assertEqual(lines[0], report676.HEADER678)
        lines[0] = report676.HEADER679
        idx = next(i for i, l in enumerate(lines) if l.startswith("lwC678Flags="))
        v_row1 = (
            "lwV679Flags=31 lwV679RingOk=1 lwV679Pushed=6 lwV679DropFull=0 lwV679DropBig=0 "
            "lwV679BadNal=0 lwV679HwInit=1 lwV679InitErr=0 lwV679HdrOk=1"
        )
        v_row2 = (
            "lwV679Width=800 lwV679Height=480 lwV679DecOk=6 lwV679DecErr=0 lwV679RenOk=6 "
            "lwV679RenErr=0 lwV679WaitIdr=0 lwV679MaxDecMs=38 lwV679MaxRenMs=4"
        )
        lines[idx + 1:idx + 1] = [v_row1, v_row2]
        out679 = report676.summary(lines, pair_check.LAB_FIELDS, details=True)
        self.assertTrue(out679.startswith("SD679_H264_OVERLAY_90S"), out679)
        self.assertIn("vid679 ringOk=1 pushed=6 dropFull=0 dropBig=0 badNal=0 hwInit=1 initErr=0 hdrOk=1 size=800x480 decOk=6 decErr=0 renOk=6 renErr=0 waitIdr=0 maxDecMs=38 maxRenMs=4", out679)

        # Inconsistent report: renOk=1 with hdrOk=0 must fail
        bad_lines = list(lines)
        bad_lines[idx + 1] = v_row1.replace("lwV679HdrOk=1", "lwV679HdrOk=0")
        bad_out = report676.summary(bad_lines, pair_check.LAB_FIELDS, details=True)
        self.assertTrue(bad_out.startswith("SD679_INCONSISTENT"), bad_out)
        self.assertIn("v679-ren-without-dec", bad_out)


if __name__ == "__main__":
    unittest.main()
