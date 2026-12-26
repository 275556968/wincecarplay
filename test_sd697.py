r"""Offline ARMv4T/ARMv5TE/ARMv6 Unicorn verification suite for CEProbe 6.97 SD.

Covers:
1. TestEdge264Opt697:
   - Strictly ARMv6 integer user-mode only (check_armv6_int_only passes; zero mcr/mrc/ldrex/strex/VFP/NEON/ARMv7)
   - ARMv6 SIMD instructions (usat, uxtb16/uxtab16, clz) actually emitted
   - 0-byte Y/U/V equality vs 6.95 baseline and FFmpeg (db=0) across 800x480, 640x384, 480x288 (db=0 & db=1)
   - >= 10% instruction-count reduction vs 6.95 at 800x480 (both db=0 and db=1)
2. TestCeboot697Unicorn:
   - Executes real compiled CEBOOT697.EXE PE across 3 scenarios:
     normal cold boot (SignalStarted(110) first -> SD poll -> MAGR wait -> CreateProcessW IPNCM697.EXE),
     SD removed (silent exit 0, 0 CreateProcessW, 0 MessageBoxW),
     MAGR timeout (still launches IPNCM697.EXE cleanly).
3. TestSwap697Unicorn:
   - 6.97 magics (0x56363936, 0x41363936), defaults (audioProfile=1, standbyMode=1, autoStartZero=1, asyncDecode=0)
   - One-time CFG688.DAT migration (reserved[2]==0 -> audioProfile=1; reserved[2]==1 preserves audioProfile=0)
   - Boot autostart install (\iNAND\CEBOOT697.EXE + HKLM\init\Launch110 + Depend110 + RegFlushKey),
     pre-existing Launch110 detection, and clean uninstall on explicit removal (zero writes to \StaticStore\)
   - CVR double-buffering (fbSurf + fbSurf2_696): frame 1 renders surf0 with 0 pre-wait;
     frame 2 locks/copies surf1 BEFORE waiting, then cvrWait -> cvrRender(surf1); frame 3 flips back to surf0
   - Finger-pad touch stabilizer: tap deadzone/snap, drag EMA smoothing + lift-off clamp,
     local button lift-off tolerance, and Quick Menu corner triple-tap / top-edge swipe
4. TestInfo697AndTouchScale:
   - Parses all 8 info696_* bplists, checks MAC offset, widthPhysical/heightPhysical, HID Logical Maximum (W-1, H-1)
   - Compiles and runs touch681_plain in Unicorn across all 4 resolution modes verifying exact scaling & clamping
5. TestReport697AndStage:
   - report697 + pair_check.py verdict matrix, strict 6.95/6.94/6.93 isolation, and SD697_QA_STAGE assertions.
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

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_CPU_ARM_1136

import build
import build_sd688
import build_sd695
import build_sd697
from build_sd665 import arm_profile
from test_sd680 import _make_high_l31_sample, _split_annexb_nals
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd688 import _build_edge_bench_elf, _run_edge_elf as run_bench
from unittest.mock import patch


def _run_edge_elf(*args):
    def arm1136(*a):
        cpu = Uc(*a)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_1136)
        return cpu
    with patch('unicorn.Uc', arm1136):
        return run_bench(*args)


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report693  # noqa: E402
import report695  # noqa: E402
import report697  # noqa: E402


class TestEdge264Opt697(unittest.TestCase):
    def test_armv6_simd_bit_exact_and_speedup_vs_695(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264_697_ut_"))
        base_objs = build_sd695.edge264_objects(td / "base695")
        opt_objs = build_sd697.edge264_objects(td / "opt697")
        c_main = build_sd697.check_armv6_int_only(opt_objs[0])
        c_rt = build_sd697.check_armv6_int_only(opt_objs[1])
        self.assertGreater(c_main.get("usat", 0), 0)
        self.assertGreater(c_main.get("uxtb16", 0) + c_main.get("uxtab16", 0), 0)
        self.assertGreater(c_rt.get("clz", 0), 0)

        rt_ut = td / "rt_ut.o"
        build_sd688._compile_edge264_unit_v5(
            ROOT / "driver/iphone/edge264_wince/edge264_rt.c", rt_ut, "-O3",
            ["-Wall", "-Werror", "-DEDGE264_RT_FAST_MEM", "-I", str(ROOT / "driver/iphone/edge264_wince")],
        )
        rt_v6 = td / 'rt_v6.o'
        shim = ROOT / 'driver/iphone/edge264_wince'
        build_sd697._compile_edge264_unit_v6(shim / 'edge264_rt.c', rt_v6, '-O3', ['-DEDGE264_OPT696','-DEDGE264_RT_FAST_MEM','-I', str(shim)])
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
            base_elf = _build_edge_bench_elf(td, base_objs, rt_ut, w, h, nframes, f"b695_{w}x{h}")
            opt_elf = _build_edge_bench_elf(td, opt_objs, rt_v6, w, h, nframes, f"o697_{w}x{h}")
            for db in (0, 1):
                c_base, yuv_base = _run_edge_elf(base_elf, blob, w, h, nframes, db)
                c_opt, yuv_opt = _run_edge_elf(opt_elf, blob, w, h, nframes, db)
                self.assertEqual(yuv_opt, yuv_base, f"Y/U/V mismatch vs 6.95 at {w}x{h} db={db}")
                if db == 0:
                    self.assertEqual(yuv_opt, ref_yuv, f"Y/U/V mismatch vs FFmpeg at {w}x{h} db=0")
                pct = (c_base - c_opt) * 100.0 / c_base
                print(f"[6.97 edge264] {w}x{h} db={db}: base695={c_base:,} opt697={c_opt:,} delta={pct:+.2f}%", flush=True)
                self.assertLess(c_opt, c_base, f"Expected speedup vs 6.95 at {w}x{h} db={db}")
                if w == 800 and h == 480:
                    self.assertGreaterEqual(pct, 10.0, f"Expected >=10% drop at 800x480 db={db}, got {pct:.2f}%")


def _run_ceboot(exe_path, sd_ready_at=3, magr_ready_at=2):
    pe = pefile.PE(str(exe_path))
    assert pe.FILE_HEADER.Machine == 448 and pe.OPTIONAL_HEADER.Subsystem == 9
    (dll_entry,) = pe.DIRECTORY_ENTRY_IMPORT
    assert dll_entry.dll.lower() == b"coredll.dll"

    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_1136)
    base = pe.OPTIONAL_HEADER.ImageBase
    cpu.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
    cpu.mem_write(base, pe.get_memory_mapped_image())
    cpu.mem_map(0x200000, 64 * 1024)
    cpu.mem_map(0x300000, 4096)
    end = 0x300FF0
    cpu.reg_write(UC_ARM_REG_SP, 0x20FFF0)
    cpu.reg_write(UC_ARM_REG_LR, end)

    def w32(p, n):
        cpu.mem_write(p, struct.pack("<I", n & 0xFFFFFFFF))

    def read_wstr(p):
        if not p:
            return None
        buf = bytearray()
        for i in range(0, 640, 2):
            ch = bytes(cpu.mem_read(p + i, 2))
            if ch == b"\x00\x00":
                break
            buf.extend(ch)
        return buf.decode("utf-16le", "replace")

    calls = {}

    def stub(s):
        ptr = 0x300000 + 4 * len(calls)
        calls[ptr] = s
        w32(ptr, 0xE12FFF1E)
        return ptr

    for imp in dll_entry.imports:
        w32(imp.address, stub(imp.name.decode()))

    dyn = {n: stub(n) for n in ("SignalStarted", "FindWindowW", "Sleep", "CreateProcessW")}
    events = []
    state = {"sd_polls": 0, "magr_polls": 0, "sleeps": [], "created": [], "handles": 0, "msgboxes": 0}

    def hook(uc, addr, size, _):
        name = calls.get(addr)
        if not name:
            return
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R0 + 1)
        if name == "GetModuleHandleW":
            uc.reg_write(UC_ARM_REG_R0, 0x40000000 if (read_wstr(r0) or "").lower() == "coredll.dll" else 0)
        elif name == "GetProcAddressW":
            uc.reg_write(UC_ARM_REG_R0, dyn.get(read_wstr(r1), 0))
        elif name == "SignalStarted":
            events.append(("SignalStarted", r0))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "CreateFileW":
            path = read_wstr(r0)
            if path.endswith("IPNCM697.EXE"):
                state["sd_polls"] += 1
            ok = sd_ready_at is not None and state["sd_polls"] >= sd_ready_at
            if ok and path in (r"\Storage Card\CEProbe\IPNCM697.EXE", r"\Storage Card\CEProbe\CP10.ID"):
                state["handles"] += 1
                uc.reg_write(UC_ARM_REG_R0, 0x5000 + state["handles"])
            else:
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
        elif name == "CloseHandle":
            uc.reg_write(UC_ARM_REG_R0, 1)
        elif name == "Sleep":
            events.append(("Sleep", r0))
            state["sleeps"].append(r0)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "FindWindowW":
            state["magr_polls"] += 1
            cls, ttl = read_wstr(r0), read_wstr(r1)
            ok = magr_ready_at is not None and state["magr_polls"] >= magr_ready_at and cls == "Roadrover Manager" and ttl == "MAGR"
            uc.reg_write(UC_ARM_REG_R0, 0x70022700 if ok else 0)
        elif name == "CreateProcessW":
            path = read_wstr(r0)
            events.append(("CreateProcessW", path))
            state["created"].append(path)
            pi_ptr = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP) + 20, 4))[0]
            if pi_ptr:
                uc.mem_write(pi_ptr, struct.pack("<IIII", 0x6001, 0x6002, 123, 456))
            uc.reg_write(UC_ARM_REG_R0, 1)
        elif name == "MessageBoxW":
            state["msgboxes"] += 1
            uc.reg_write(UC_ARM_REG_R0, 1)

    cpu.hook_add(UC_HOOK_CODE, hook, begin=0x300000, end=0x300FFF)
    cpu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, count=200000)
    assert cpu.reg_read(UC_ARM_REG_PC) == end
    return cpu.reg_read(UC_ARM_REG_R0), events, state


class TestCeboot697Unicorn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env_stage = os.environ.get("SD697_QA_STAGE")
        if env_stage:
            cls.exe = Path(env_stage) / build_sd697.BOOT_EXE
        else:
            td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="ceboot697_ut_"))
            build.work, saved = td, build.work
            try:
                build.build("CEBOOT697", folder=td, src="probe/ceboot697.c")
            finally:
                build.work = saved
            cls.exe = td / "CEBOOT697.EXE"

    def test_normal_cold_boot_sequence(self):
        rc, events, st = _run_ceboot(self.exe, sd_ready_at=3, magr_ready_at=2)
        self.assertEqual(rc, 0)
        self.assertEqual(events[0], ("SignalStarted", 110))
        self.assertEqual(st["created"], [r"\Storage Card\CEProbe\IPNCM697.EXE"])
        self.assertEqual(st["msgboxes"], 0)
        self.assertEqual(st["sleeps"][-1], 800)

    def test_sd_removed_exits_silently(self):
        rc, events, st = _run_ceboot(self.exe, sd_ready_at=None, magr_ready_at=1)
        self.assertEqual(rc, 0)
        self.assertEqual(events[0], ("SignalStarted", 110))
        self.assertEqual(st["created"], [])
        self.assertEqual(st["msgboxes"], 0)
        self.assertEqual(len(st["sleeps"]), 50)

    def test_magr_timeout_still_launches(self):
        rc, events, st = _run_ceboot(self.exe, sd_ready_at=1, magr_ready_at=None)
        self.assertEqual(rc, 0)
        self.assertEqual(events[0], ("SignalStarted", 110))
        self.assertEqual(st["created"], [r"\Storage Card\CEProbe\IPNCM697.EXE"])
        self.assertEqual(st["magr_polls"], 12)


@arm_profile()
def _build_swap697_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap697_"))
    (td / "observer697.h").write_text("static const unsigned char observer697[16] = {0};\n", encoding="ascii")
    (td / "ceboot697.h").write_text(
        "static const unsigned char ceboot697[12] = {0x4d,0x5a,0x90,0x00,0x03,0x00,0x00,0x00,0xde,0xad,0xbe,0xef};\n",
        encoding="ascii",
    )
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 698))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 698)),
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
} VfsFile697;
typedef struct {
    int used;
    int idx;
    unsigned pos;
} VfsHandle697;
static VfsFile697 g_vfs[10];
static VfsHandle697 g_vh[8];
U g_last_err697;
static U g_rng_ctr697;

U g_post_cnt697, g_getdc_cnt697, g_show_cnt697, g_hide_cnt697;
U g_last_show_h697, g_last_show_cmd697, g_fg_hwnd697, g_setfg_last697;
U g_bt_hwnd697, g_magr_hwnd697;
U g_reg_has_launch697, g_reg_has_depend697, g_reg_flush_cnt697, g_reg_write_cnt697;
U g_staticstore_touched697, g_boot_fault697;
C g_reg_launch697[128];
B g_reg_depend697[16];
U g_reg_depend_sz697;

static int vfs_find(const C *p) {
    for (int i = 0; i < 10; i++) {
        if (g_vfs[i].used && wstr_eq(g_vfs[i].name, p)) return i;
    }
    return -1;
}
static int wstr_starts(const C *s, const C *pfx) {
    for (int i = 0; pfx[i]; i++) if (s[i] != pfx[i]) return 0;
    return 1;
}
static void vfs_copy_name(C *dst, const C *src) {
    int i = 0;
    while (src[i] && i < 63) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void copy_w(C *dst, int cap, const C *src) {
    int i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
U mock697_CreateFileW(const C *p, U access, U share, void *sa, U disp, U flags, U tmpl) {
    (void)access; (void)share; (void)sa; (void)flags; (void)tmpl;
    if (wstr_starts(p, L"\\StaticStore\\")) g_staticstore_touched697++;
    if (wstr_ends(p, L"CP10.ID")) { g_marker_pos = 0u; return 0x6001u; }
    if (disp == 1 && g_boot_fault697==2) { g_last_err697=5; return 0xffffffffu; }
    int idx = vfs_find(p);
    if (disp == 3u) {
        if (idx < 0) { g_last_err697 = 2u; return 0xffffffffu; }
    } else if (disp == 2u || disp == 1u) {
        if (disp == 1u && idx >= 0) return 0xffffffffu;
        if (idx < 0) {
            for (int i = 0; i < 10; i++) if (!g_vfs[i].used) { idx = i; break; }
            if (idx < 0) return 0xffffffffu;
            g_vfs[idx].used = 1;
            vfs_copy_name(g_vfs[idx].name, p);
        }
        g_vfs[idx].len = 0u;
    } else return 0xffffffffu;
    for (int h = 0; h < 8; h++) {
        if (!g_vh[h].used) { g_vh[h].used = 1; g_vh[h].idx = idx; g_vh[h].pos = 0u; return (U)(0x5000 + h); }
    }
    return 0xffffffffu;
}
U mock697_ReadFile(U fd, void *buf, U n, U *got, void *ov) {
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
    VfsFile697 *f = &g_vfs[g_vh[h].idx];
    U rem = g_vh[h].pos < f->len ? f->len - g_vh[h].pos : 0u;
    U take = n < rem ? n : rem;
    B *d = (B *)buf;
    for (U i = 0; i < take; i++) d[i] = f->data[g_vh[h].pos + i];
    g_vh[h].pos += take;
    if (got) *got = take;
    return 1u;
}
U mock697_WriteFile(U fd, const void *buf, U n, U *wrote, void *ov) {
    (void)ov;
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile697 *f = &g_vfs[g_vh[h].idx];
    if (g_vh[h].pos + n > sizeof(f->data)) return 0u;
    const B *s = (const B *)buf;
    for (U i = 0; i < n; i++) f->data[g_vh[h].pos + i] = s[i];
    g_vh[h].pos += n;
    if (g_vh[h].pos > f->len) f->len = g_vh[h].pos;
    if (wrote) *wrote = n;
    return 1u;
}
U mock697_CloseHandle(U fd) {
    int h = (int)fd - 0x5000;
    if (h >= 0 && h < 8 && g_vh[h].used) { g_vh[h].used = 0; return 1u; }
    return 1u;
}
U mock697_DeleteFileW(const C *p) {
    int idx = vfs_find(p);
    if (idx < 0) { g_last_err697 = 2u; return 0u; }
    g_vfs[idx].used = 0; g_vfs[idx].len = 0u; return 1u;
}
U mock697_MoveFileW(const C *src, const C *dst) {
    int si = vfs_find(src);
    if (si < 0 || vfs_find(dst) >= 0) return 0u;
    vfs_copy_name(g_vfs[si].name, dst);
    return 1u;
}
U mock697_GetFileAttributesW(const C *p) {
    if (wstr_eq(p, L"\\iNAND")) return g_boot_fault697==1 ? 0xffffffffu : 0x10u;
    if (wstr_ends(p, L"CP10.ID")) return 0x20u;
    return vfs_find(p) >= 0 ? 0x20u : 0xffffffffu;
}
static U mock697_FlushFileBuffers(U fd) { (void)fd; return 1u; }
static U mock697_CryptAcquireContextW(U *h, void *a, void *b, U c, U d) { (void)a;(void)b;(void)c;(void)d;*h=0x7777u;return 1u; }
static U mock697_CryptGenRandom(U h, U n, B *p) { (void)h; g_rng_ctr697++; for(U i=0;i<n;i++) p[i]=(B)(i+g_rng_ctr697); return 1u; }
static U mock697_CryptReleaseContext(U h, U f) { (void)h;(void)f;return 1u; }
static U mock697_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) { (void)a;(void)b;(void)fn;(void)p;(void)c;if(id)*id=99u;return 0x4242u; }
static U mock697_ok(void) { return 0u; }
static void mock697_Sleep(U ms) { (void)ms; }
static U mock697_PostMessageW(U h, U msg, U w, U l) { (void)h;(void)msg;(void)w;(void)l;g_post_cnt697++;return 1u; }
static U mock697_GetForegroundWindow(void) { return g_fg_hwnd697; }
static U mock697_SetForegroundWindow(U h) { g_setfg_last697 = h; g_fg_hwnd697 = h; return 1u; }
static int mock697_GetClassNameW(U h, C *b, int cap) {
    if (h == g_bt_hwnd697) copy_w(b, cap, L"CISWnd");
    else if (h == g_magr_hwnd697) copy_w(b, cap, L"Roadrover Manager");
    else copy_w(b, cap, L"Other");
    return 1;
}
static int mock697_GetWindowTextW(U h, C *b, int cap) {
    if (h == g_bt_hwnd697) copy_w(b, cap, L"CIS Bluetooth");
    else if (h == g_magr_hwnd697) copy_w(b, cap, L"MAGR");
    else copy_w(b, cap, L"Other");
    return 1;
}
static U mock697_FindWindowW(const C *c, const C *t) {
    if (c && t && wstr_eq(c, L"CISWnd") && wstr_eq(t, L"CIS Bluetooth")) return g_bt_hwnd697;
    if (c && t && wstr_eq(c, L"Roadrover Manager") && wstr_eq(t, L"MAGR")) return g_magr_hwnd697;
    return 0u;
}
static int mock697_RegOpenKeyExW(U root, const C *sub, U o, U s, U *out) {
    (void)o; (void)s;
    if (root == 0x80000002u && sub && wstr_eq(sub, L"init")) { *out = 0x9100u; return 0; }
    return 2;
}
static int mock697_RegQueryValueExW(U hk, const C *n, U *r, U *typ, void *buf, U *sz) {
    (void)r;
    if (hk != 0x9100u) return 6;
    if (wstr_eq(n, L"Launch110") && g_reg_has_launch697) {
        U need = 0u;
        while (g_reg_launch697[need]) need++;
        need = (need + 1u) * 2u;
        if (typ) *typ = 1u;
        if (buf && sz && *sz >= need) memcpy(buf, g_reg_launch697, need);
        if (sz) *sz = need;
        return 0;
    }
    if (wstr_eq(n, L"Depend110") && g_reg_has_depend697) {
        if (typ) *typ = 3u;
        if (buf && sz && *sz >= g_reg_depend_sz697) memcpy(buf, g_reg_depend697, g_reg_depend_sz697);
        if (sz) *sz = g_reg_depend_sz697;
        return 0;
    }
    return 2;
}
static int mock697_RegSetValueExW(U hk, const C *n, U r, U typ, const void *buf, U sz) {
    (void)r;
    if (hk != 0x9100u) return 6;
    g_reg_write_cnt697++;
    if (wstr_eq(n, L"Launch110") && typ == 1u && sz <= sizeof(g_reg_launch697)) {
        memcpy(g_reg_launch697, buf, sz);
        g_reg_has_launch697 = 1u;
        return 0;
    }
    if (wstr_eq(n, L"Depend110") && typ == 3u && sz <= sizeof(g_reg_depend697)) {
        memcpy(g_reg_depend697, buf, sz);
        g_reg_depend_sz697 = sz;
        g_reg_has_depend697 = 1u;
        return 0;
    }
    return 87;
}
static int mock697_RegDeleteValueW(U hk, const C *n) {
    if (hk != 0x9100u) return 6;
    if (wstr_eq(n, L"Launch110")) { g_reg_has_launch697 = 0u; g_reg_launch697[0] = 0; return 0; }
    if (wstr_eq(n, L"Depend110")) { g_reg_has_depend697 = 0u; g_reg_depend_sz697 = 0u; return 0; }
    return 2;
}
static int mock697_RegFlushKey(U root) { if (root == 0x80000002u) g_reg_flush_cnt697++; return 0; }
static int mock697_RegCloseKey(U hk) { (void)hk; return 0; }
""" + EXTRA_682_SHIMS_C
    start_i = SWAP_MOCKS_C.index("U CreateFileW(")
    end_i = SWAP_MOCKS_C.index("U WaitForSingleObject(")
    vfs_wrappers = (
        extra_mocks
        + "\nU CreateFileW(const C *p, U a, U b, void *c, U d, U e, U f) { return mock697_CreateFileW(p,a,b,c,d,e,f); }\n"
        + "U ReadFile(U fd, void *b, U n, U *g, void *o) { return mock697_ReadFile(fd,b,n,g,o); }\n"
        + "U WriteFile(U fd, const void *b, U n, U *w, void *o) { return mock697_WriteFile(fd,b,n,w,o); }\n"
        + "U CloseHandle(U fd) { return mock697_CloseHandle(fd); }\n"
    )
    patched = SWAP_MOCKS_C[:start_i] + vfs_wrappers + SWAP_MOCKS_C[end_i:]
    patched = patched.replace("U GetLastError(void) { return 0u; }", "extern U g_last_err697; U GetLastError(void) { return g_last_err697; }", 1)
    patched = patched.replace("U ShowWindow(U h, U cmd) { (void)h; (void)cmd; return 1u; }", "U ShowWindow(U h, U cmd) { g_last_show_h697=h; g_last_show_cmd697=cmd; if(!cmd) g_hide_cnt697++; else g_show_cnt697++; return 1u; }", 1)
    patched = patched.replace("U GetDC(U h) { (void)h; return 0x3002u; }", "U GetDC(U h) { (void)h; g_getdc_cnt697++; return 0x3002u; }", 1)
    patched = patched.replace(
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;",
        "void *GetProcAddressW(U mod, const C *name) {\n    (void)mod;\n"
        "    if (wstr_eq(name, L\"DeleteFileW\")) return (void *)mock697_DeleteFileW;\n"
        "    if (wstr_eq(name, L\"MoveFileW\")) return (void *)mock697_MoveFileW;\n"
        "    if (wstr_eq(name, L\"FlushFileBuffers\")) return (void *)mock697_FlushFileBuffers;\n"
        "    if (wstr_eq(name, L\"GetFileAttributesW\")) return (void *)mock697_GetFileAttributesW;\n"
        "    if (wstr_eq(name, L\"CryptAcquireContextW\")) return (void *)mock697_CryptAcquireContextW;\n"
        "    if (wstr_eq(name, L\"CryptGenRandom\")) return (void *)mock697_CryptGenRandom;\n"
        "    if (wstr_eq(name, L\"CryptReleaseContext\")) return (void *)mock697_CryptReleaseContext;\n"
        "    if (wstr_eq(name, L\"CreateThread\")) return (void *)mock697_CreateThread;\n"
        "    if (wstr_eq(name, L\"Sleep\")) return (void *)mock697_Sleep;\n"
        "    if (wstr_eq(name, L\"PostMessageW\")) return (void *)mock697_PostMessageW;\n"
        "    if (wstr_eq(name, L\"GetForegroundWindow\")) return (void *)mock697_GetForegroundWindow;\n"
        "    if (wstr_eq(name, L\"SetForegroundWindow\")) return (void *)mock697_SetForegroundWindow;\n"
        "    if (wstr_eq(name, L\"GetClassNameW\")) return (void *)mock697_GetClassNameW;\n"
        "    if (wstr_eq(name, L\"GetWindowTextW\")) return (void *)mock697_GetWindowTextW;\n"
        "    if (wstr_eq(name, L\"FindWindowW\")) return (void *)mock697_FindWindowW;\n"
        "    if (wstr_eq(name, L\"RegOpenKeyExW\")) return (void *)mock697_RegOpenKeyExW;\n"
        "    if (wstr_eq(name, L\"RegQueryValueExW\")) return (void *)mock697_RegQueryValueExW;\n"
        "    if (wstr_eq(name, L\"RegSetValueExW\")) return (void *)mock697_RegSetValueExW;\n"
        "    if (wstr_eq(name, L\"RegDeleteValueW\")) return (void *)mock697_RegDeleteValueW;\n"
        "    if (wstr_eq(name, L\"RegFlushKey\")) return (void *)mock697_RegFlushKey;\n"
        "    if (wstr_eq(name, L\"RegCloseKey\")) return (void *)mock697_RegCloseKey;\n"
        "    if (wstr_eq(name, L\"waveOutOpen\")) return (void *)mock697_ok;\n"
        "    if (wstr_eq(name, L\"waveOutPrepareHeader\")) return (void *)mock697_ok;\n"
        "    if (wstr_eq(name, L\"waveOutWrite\")) return (void *)mock697_ok;\n"
        "    if (wstr_eq(name, L\"waveOutUnprepareHeader\")) return (void *)mock697_ok;\n"
        "    if (wstr_eq(name, L\"waveOutReset\")) return (void *)mock697_ok;\n"
        "    if (wstr_eq(name, L\"waveOutClose\")) return (void *)mock697_ok;",
    )
    patched = patched.replace('if (wstr_eq(name, L"DeleteFileW"))', 'if (wstr_eq(name, L"SignalStarted")) return (void *)mock697_ok; if (wstr_eq(name, L"DeleteFileW"))')
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
extern U g_tick;
extern U g_post_cnt697, g_getdc_cnt697, g_show_cnt697, g_hide_cnt697;
extern U g_bt_hwnd697, g_magr_hwnd697, g_fg_hwnd697;
extern U g_reg_has_launch697, g_reg_has_depend697, g_reg_flush_cnt697, g_reg_write_cnt697;
extern U g_staticstore_touched697, g_boot_fault697;
extern C g_reg_launch697[128];
extern B g_reg_depend697[16];
extern U g_reg_depend_sz697;
extern U mock697_GetFileAttributesW(const C *);
extern int vfs_find(const C *);

static U ut697_ev_cnt, ut697_csurf_cnt, ut697_ev[32], ut697_ev_arg[32];
static B ut697_s0[4096], ut697_s1[4096];
static U ut697_h0[4], ut697_h1[4];
static void ut697_log(U kind, U arg) {
    if (ut697_ev_cnt < 32u) { ut697_ev[ut697_ev_cnt] = kind; ut697_ev_arg[ut697_ev_cnt] = arg; ut697_ev_cnt++; }
}
static int ut697_cvr_csurf(void *vr, void **out, U n) {
    (void)vr; (void)n;
    if (ut697_csurf_cnt == 0u) { ut697_h0[1] = (U)ut697_s0; *out = ut697_h0; }
    else { ut697_h1[1] = (U)ut697_s1; *out = ut697_h1; }
    ut697_csurf_cnt++;
    return 0;
}
static int ut697_cvr_dsurf(void *vr, void *s) { (void)vr;(void)s;return 0; }
static int ut697_cvr_lock(void *vr, void *s) { (void)vr; ut697_log(1u, s == ut697_h1 ? 1u : 0u); return 0; }
static int ut697_cvr_unlock(void *vr, void *s) { (void)vr; ut697_log(2u, s == ut697_h1 ? 1u : 0u); return 0; }
static int ut697_cvr_wait(void *vr) { (void)vr; ut697_log(3u, 0u); return 0; }
static int ut697_cvr_render(void *vr, void *s, U f) { (void)vr;(void)f; ut697_log(4u, s == ut697_h1 ? 1u : 0u); return 0; }
static U ut697_open_key_fail(U r, const C *s, U o, U a, U *out) { (void)r;(void)s;(void)o;(void)a;(void)out; return 5u; }

static VidRing680 ut697_ring;
static Session20 ut697_sess;
static Gate ut697_gate;

U h697_test_all(void) {
    /* 1. Magics & defaults (Bluetooth Profile B default!) */
    if (VID680_MAGIC != 0x56363937u) return 1u;
    if (AUD683_MAGIC != 0x41363937u) return 2u;
    if (settings683.videoResMode != 2u || settings683.usbReadSize != 16384u ||
        settings683.asyncDecode != 0u || settings683.autoStartZero != 1u ||
        settings683.standbyMode != 1u || settings683.audioProfile != 1u) return 3u;

    /* 2. One-time CFG688.DAT migration: reserved[2]==0 -> audioProfile=1; reserved[2]==1 preserves 0 */
    {
        Cfg688Disk d;
        U fd, wrote = 0u;
        vid680_wipe_mem(&d, sizeof(d));
        d.magic = CFG688_MAGIC; d.version = CFG688_VERSION;
        d.videoResMode = 0u; d.audioProfile = 0u; d.nightMode = 1u; d.audioEnabled = 1u;
        d.skipDeblock = 1u; d.usbReadSize = 16384u; d.permanentMode = 1u; d.asyncDecode = 0u;
        d.reserved[0] = 1u; d.reserved[1] = 0u; d.reserved[2] = 0u;
        d.crc = cfg688_fnv1a(&d, (U)(sizeof(d) - 4u));
        fd = CreateFileW(CFG688_PATH, 0x40000000u, 0, 0, 2u, 0x80u, 0);
        if (fd == BAD) return 10u;
        WriteFile(fd, &d, (U)sizeof(d), &wrote, 0);
        CloseHandle(fd);

        settings683.audioProfile = 0u;
        (void)ui681_input(0x8888u, 1u, 0u, 0u);
        if (settings683.audioProfile != 1u || settings683.videoResMode != 0u) return 11u;

        /* Now toggle back to wired PCM (0) -> saved with reserved[2]=1 -> must stay 0 on reload */
        ui683_handle_local(0x8888u, UI688_SET_AUDPROF);
        if (settings683.audioProfile != 0u) return 12u;
        settings683.audioProfile = 1u;
        if (!cfg688_load(&settings683) || settings683.audioProfile != 0u) return 13u;
        /* Restore BT default */
        settings683.audioProfile = 1u;
        settings683.videoResMode = 2u;
        settings683.standbyMode = 1u;
        (void)cfg688_save(&settings683);
    }

    /* 3. Boot autostart install + pre-existing detection + clean uninstall (zero StaticStore touch) */
    g_bt_hwnd697 = 0x70024FA0u;
    g_magr_hwnd697 = 0x70022700u;
    g_fg_hwnd697 = g_magr_hwnd697;
    g_reg_has_launch697 = g_reg_has_depend697 = g_reg_flush_cnt697 = g_reg_write_cnt697 = 0u;
    g_staticstore_touched697 = 0u;
    core = GetModuleHandleW(L"coredll.dll");
    open_key = ut697_open_key_fail;
    gate = &ut697_gate; snap = &ut697_sess.first;
    ui695_after_create(0x8888u);
    if (g_reg_write_cnt697) return 19u;
    ui696_sync_boot_autostart(1u);
    if (ui696BootRegPreExisting != 0u) return 20u;
    if (ui696BootFileInstalled != 1u || ui696BootRegInstalled != 1u || ui696BootFlushed != 1u) return 21u;
    if (!g_reg_has_launch697 || !g_reg_has_depend697 || g_reg_depend_sz697 != 6u) return 22u;
    if (g_reg_depend697[0] != 0x14u || g_reg_depend697[2] != 0x1Eu || g_reg_depend697[4] != 0x32u) return 23u;
    if (!ui695_wstr_eq(g_reg_launch697, L"\\iNAND\\CEBOOT697.EXE")) return 24u;
    if (mock697_GetFileAttributesW(L"\\iNAND\\CEBOOT697.EXE") == BAD) return 25u;
    if (g_staticstore_touched697 != 0u) return 26u;

    /* Probe detects pre-existing Launch110 on next boot */
    ui696BootRegPreExisting = 0u;
    ui696_probe_preexisting_boot();
    if (ui696BootRegPreExisting != 1u) return 27u;

    /* Removing boot registration deletes Launch110, Depend110, flushes HKLM, and deletes \iNAND\CEBOOT697.EXE */
    g_reg_flush_cnt697 = 0u;
    ui696_sync_boot_autostart(0u);
    if (ui696BootRegInstalled) return 28u;
    if (g_reg_has_launch697 || g_reg_has_depend697 || g_reg_flush_cnt697 != 1u) return 29u;
    if (mock697_GetFileAttributesW(L"\\iNAND\\CEBOOT697.EXE") != BAD) return 30u;
    g_reg_has_launch697 = 1u; g_reg_launch697[0] = 'X'; g_reg_launch697[1] = 0;
    ui696_sync_boot_autostart(1u);
    ui696_sync_boot_autostart(0u);
    if (!g_reg_has_launch697 || g_reg_launch697[0] != 'X' || g_reg_write_cnt697 != 2u) return 32u;
    g_reg_has_launch697 = 0u;
    if (bootStage697!=1 || ui696BootLastErr!=183) return 33u;
    g_boot_fault697=1;
    ui696_sync_boot_autostart(1);
    if (bootStage697!=2 || !ui696BootLastErr || g_reg_has_launch697) return 34u;
    g_boot_fault697=2;
    ui696_sync_boot_autostart(1);
    if (bootStage697!=3 || ui696BootLastErr!=5 || g_reg_has_launch697) return 35u;
    g_boot_fault697=0;
    /* Re-enable */
    ui696_sync_boot_autostart(1u);
    if (!g_reg_has_launch697 || mock697_GetFileAttributesW(L"\\iNAND\\CEBOOT697.EXE") == BAD) return 31u;

    /* 4. CVR double-buffering overlap: F1 renders s0 (0 wait), F2 locks s1 BEFORE wait then renders s1, F3 locks s0 BEFORE wait */
    vid680_wipe_mem(&vid680, sizeof(vid680));
    vid680.swMode = 1u; vid680.fbMode = 1u; vid680.vrOk = 1u;
    vid680.hVR = 0x2222u; vid680.vr = (void *)0x1111u;
    vid680.width = 16u; vid680.height = 16u; vid680.yStride = 16u; vid680.uvStride = 8u;
    vid680.cvrCreateSurf = ut697_cvr_csurf; vid680.cvrDestroySurf = ut697_cvr_dsurf;
    vid680.cvrLockSurf = ut697_cvr_lock; vid680.cvrUnlockSurf = ut697_cvr_unlock;
    vid680.cvrWait = ut697_cvr_wait; vid680.cvrRender = ut697_cvr_render;
    static B pY[256], pU[64], pV[64];
    for (U i = 0u; i < 256u; i++) pY[i] = (B)i;
    for (U i = 0u; i < 64u; i++) { pU[i] = (B)(i + 1u); pV[i] = (B)(255u - i); }
    ut697_ev_cnt = ut697_csurf_cnt = 0u;
    if (!vid680_copy_planes_to_cvr(pY, pU, pV, 16u, 8u, 16u, 16u)) return 40u;
    if (!vid680_copy_planes_to_cvr(pY, pU, pV, 16u, 8u, 16u, 16u)) return 41u;
    if (!vid680_copy_planes_to_cvr(pY, pU, pV, 16u, 8u, 16u, 16u)) return 42u;
    if (ut697_csurf_cnt != 2u || ut697_ev_cnt != 11u) return 43u;
    /* Expected sequence: [L0,U0,R0,  L1,U1,W,R1,  L0,U0,W,R0] */
    if (ut697_ev[0]!=1u||ut697_ev_arg[0]!=0u || ut697_ev[1]!=2u || ut697_ev[2]!=4u||ut697_ev_arg[2]!=0u) return 44u;
    if (ut697_ev[3]!=1u||ut697_ev_arg[3]!=1u || ut697_ev[4]!=2u || ut697_ev[5]!=3u || ut697_ev[6]!=4u||ut697_ev_arg[6]!=1u) return 45u;
    if (ut697_ev[7]!=1u||ut697_ev_arg[7]!=0u || ut697_ev[8]!=2u || ut697_ev[9]!=3u || ut697_ev[10]!=4u||ut697_ev_arg[10]!=0u) return 46u;

    vid683_pause_overlay();
    if (vid680.fbSurf || vid680.fbSurf2_696 || vid680.fbPending696) return 47u;
    vid680.vr = (void *)0x1111u;
    ut697_ev_cnt = 0;
    /* Alias returned for both requests must fall back to pre-lock wait. */
    for (U i=0; i<2; ++i)
        if (!vid680_copy_planes_to_cvr(pY,pU,pV,16,8,16,16)) return 48u;
    if (vid680.fbSurf2_696 || ut697_ev[3]!=3 || ut697_ev[4]!=1) return 49u;
    /* 5. Finger-pad touch stabilizer */
    vid680_wipe_mem(&ut697_ring, sizeof(ut697_ring));
    ut697_ring.magic = VID680_MAGIC;
    ut697_ring.input681.magic = T681_MAGIC;
    ut697_ring.input681.epoch = 1u;
    ut697_ring.input681.ready = 1u;
    vid680.ring = &ut697_ring;
    vid680.hdrOk = 1u; vid680.renOk = 1u; vid680.flags = V680_F_RENDERED;
    vid681Scene = 1u; vid681Config = 0u;
    playing = 1u; phase = WAIT_PHONE;
    ui681.active = 1u; ui681.menuOpen = 0u; ui681.closing = 0u; ui681.focused = 1u;
    ui681.msgValid = 0u; ui681.owner = G681_NONE;
    ui696TapSnaps = ui696MoveSuppressed = ui696LiftClamps = 0u;

    /* 5a. Tap at (300,240) with wobble (308,235) and 30px lift-off jump (330,270) -> 0 MOVE, UP snapped to (300,240) */
    (void)ui681_input(0x8888u, 0x201u, 0u, (240u << 16) | 300u);
    (void)ui681_input(0x8888u, 0x200u, 0u, (235u << 16) | 308u);
    (void)ui681_input(0x8888u, 0x202u, 0u, (270u << 16) | 330u);
    if (ui696MoveSuppressed != 1u || ui696TapSnaps != 1u) return 50u;
    U g = 0u, at = 0u;
    U c0 = t681_take(&ut697_ring.input681, &g, &at);
    U c1 = t681_take(&ut697_ring.input681, &g, &at);
    U c2 = t681_take(&ut697_ring.input681, &g, &at);
    if (t681_kind(c0) != T681_DOWN || t681_x(c0) != 300u || t681_y(c0) != 240u) return 51u;
    if (t681_kind(c1) != T681_UP || t681_x(c1) != 300u || t681_y(c1) != 240u) return 52u;
    if (c2 != 0u) return 53u;

    ui681_input(0x8888u,0x201u,0,(200u<<16)|200u);
    ui681_input(0x8888u,0x200u,0,(200u<<16)|214u);
    ui681_input(0x8888u,0x202u,0,(200u<<16)|214u);
    t681_take(&ut697_ring.input681,&g,&at);
    if (t681_x(t681_take(&ut697_ring.input681,&g,&at))!=214u) return 62u;
    t681_take(&ut697_ring.input681,&g,&at);
    /* 5b. Drag beyond 8px emits smoothed MOVE, and 45px final lift-off spike clamps to last smooth pos */
    (void)ui681_input(0x8888u, 0x201u, 0u, (200u << 16) | 200u);
    (void)ui681_input(0x8888u, 0x200u, 0u, (200u << 16) | 240u); /* first -> (240,200) */
    (void)ui681_input(0x8888u, 0x200u, 0u, (200u << 16) | 260u); /* smooth -> (255,200) */
    (void)ui681_input(0x8888u, 0x202u, 0u, (245u << 16) | 290u); /* spike > 28px -> clamp to (255,200) */
    if (ui696LiftClamps != 1u) return 54u;
    (void)t681_take(&ut697_ring.input681, &g, &at); /* DOWN */
    U m0 = t681_take(&ut697_ring.input681, &g, &at);
    U m1 = m0;
    U u1 = t681_take(&ut697_ring.input681, &g, &at);
    if (t681_kind(m0) != T681_MOVE || M681(&ut697_ring.input681, Merged) != 1u || t681_y(m0) != 200u) return 55u;
    if (t681_kind(m1) != T681_MOVE || t681_x(m1) != 255u || t681_y(m1) != 200u) return 56u;
    if (t681_kind(u1) != T681_UP || t681_x(u1) != 255u || t681_y(u1) != 200u) return 57u;

    /* 5c. Local UI button tolerates lift-off 25px into blank margin */
    ui681.active = 0u; playing = 0u; phase = REMOVE; ui681.page = PAGE683_HOME;
    /* UI683_HOME_SETTINGS rect: x in [518,764), y in [78,180). Release at (784,100) is blank (hit_id==0, dx=30<=36) */
    (void)ui681_input(0x8888u, 0x201u, 0u, (100u << 16) | 754u);
    (void)ui681_input(0x8888u, 0x202u, 0u, (100u << 16) | 784u);
    if (ui681.page != PAGE683_SETTINGS) return 58u;
    /* Releasing onto a DIFFERENT button (UI683_SET_NIGHT at x=450,y=100 from UI683_SET_AUDIO at x=370,y=100) must cancel */
    (void)ui681_input(0x8888u, 0x201u, 0u, (100u << 16) | 380u);
    (void)ui681_input(0x8888u, 0x202u, 0u, (100u << 16) | 412u);
    if (settings683.audioEnabled != 1u || settings683.nightMode != 1u) return 59u;

    /* 5d. Top-edge swipe-down opens Quick Menu */
    ui681.active = 1u; playing = 1u; phase = WAIT_PHONE; ui681.menuOpen = 0u; ui681.page = PAGE683_CARPLAY;
    (void)ui681_input(0x8888u, 0x201u, 0u, (20u << 16) | 400u);
    (void)ui681_input(0x8888u, 0x200u, 0u, (90u << 16) | 405u);
    if (!ui681.menuOpen || ui681.swipeMenus != 1u) return 60u;
    ui681.menuOpen = 0; ui681.page = PAGE683_CARPLAY;
    for (U i=0; i<3; ++i) {
        ui681_input(0x8888u,0x201u,0,(40u<<16)|730u);
        ui681_input(0x8888u,0x202u,0,(42u<<16)|733u);
    }
    if (!ui681.menuOpen || ui681.tripleTapMenus != 1u) return 61u;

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
    edge_objs = build_sd697.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap697.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h697_test_all", "-u", "h697_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return elf


class TestSwap697Unicorn(unittest.TestCase):
    def test_swap697_features_and_invariants(self):
        elf = _build_swap697_elf()
        cpu = ArmElf(elf)
        rc = cpu.call("h697_test_all")
        self.assertEqual(rc, 0, f"h697_test_all failed at check #{rc}")


class TestInfo697AndTouchScale(unittest.TestCase):
    def test_info696_bplists_and_touch_scaling(self):
        txt = (ROOT / "net633/info696_bplist.h").read_text("utf-8")
        expected = {
            "info696_800_p0_bplist": (800, 480, 145, 87),
            "info696_800_bt_bplist": (800, 480, 145, 87),
            "info696_640_p0_bplist": (640, 384, 128, 77),
            "info696_640_bt_bplist": (640, 384, 128, 77),
            "info696_480_p0_bplist": (480, 288, 108, 65),
            "info696_480_bt_bplist": (480, 288, 108, 65),
            "info696_400_p0_bplist": (400, 240, 108, 65),
            "info696_400_bt_bplist": (400, 240, 108, 65),
        }
        seen = {}
        for m in re.finditer(r"static const uint8_t (\w+)\[\d+\]\s*=\s*\{([^}]+)\}", txt):
            name = m.group(1)
            bs = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(2)))
            pl = plistlib.loads(bs)
            d = pl["displays"][0]
            w, h, pw, ph = expected[name]
            self.assertEqual((d["widthPixels"], d["heightPixels"]), (w, h))
            self.assertEqual((d["widthPhysical"], d["heightPhysical"]), (pw, ph))
            hd = pl["hidDevices"][0]["hidDescriptor"]
            vals = []
            i = 0
            while i + 2 < len(hd):
                if hd[i] == 0x26:
                    vals.append(hd[i + 1] | (hd[i + 2] << 8))
                    i += 3
                else:
                    i += 1
            self.assertEqual(vals, [w - 1, h - 1, w - 1, h - 1], f"Bad HID max in {name}: {vals}")
            mac_m = re.search(rf"#define {name.upper().replace('_BPLIST', '_MAC_OFFSET')} (\d+)u", txt)
            self.assertIsNotNone(mac_m)
            off = int(mac_m.group(1))
            self.assertEqual(bs[off:off + 17], b"00:11:22:33:44:55")
            seen[name] = True
        self.assertEqual(set(seen.keys()), set(expected.keys()))

        # Compile & run touch681_plain in Unicorn across all 4 resolution modes
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="t697_"))
        tc = td / "t697.c"
        tc.write_text(r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define NET696 1
#define NET697 1
#define VID680_MAGIC 0x56363937u
typedef unsigned short u16_t;
unsigned GetTickCount(void){return 1;}
void *memcpy(void *d,const void *s,size_t n){for(unsigned i=0;i<n;i++)((char*)d)[i]=((const char*)s)[i];return d;}
static unsigned g_irm = 1u;
unsigned port696_active_info_res_mode(void) { return g_irm; }
static unsigned cmd678_put_u32(char *d, unsigned v) {
    char tmp[12]; unsigned n = 0u;
    do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    for (unsigned i = 0u; i < n; i++) d[i] = tmp[n - 1u - i];
    return n;
}
struct tcp_pcb { int x; };
#define ERR_OK 0
#define TCP_WRITE_FLAG_COPY 1
#define TCP_SND_QUEUELEN 8
static struct tcp_pcb *evPcb678;
typedef struct { unsigned ev_cseq, ev_key_ready; } CmdStub;
static CmdStub cmd678;
static size_t cmd680_seal_ev_frame(void *c, const void *p, size_t pn, void *w, size_t wn) { (void)c;(void)p;(void)pn;(void)w;(void)wn;return 0; }
static void cmd678_wipe_mem(void *p, size_t n) { (void)p;(void)n; }
static void cmd678_on_ev_close(void *p) { (void)p; }
static int tcp_write(void *a, const void *b, unsigned short c, int d) { (void)a;(void)b;(void)c;(void)d;return 0; }
static int tcp_output(void *a) { (void)a;return 0; }
static unsigned tcp_sndbuf(void *a) { (void)a;return 1024u; }
static unsigned tcp_sndqueuelen(void *a) { (void)a;return 0u; }
static void tcp_err(void *a, void *b) { (void)a;(void)b; }
static void tcp_abort(void *a) { (void)a; }
static unsigned InterlockedCompareExchange(volatile unsigned *p, unsigned x, unsigned c) { unsigned o=*p; if(o==c)*p=x; return o; }
#include "touch681.h"
typedef struct { unsigned magic; Touch681 input681; unsigned stop_flag; } VidRing680;
static struct { VidRing680 *vid_ring; } scr676;
#include "touch681_net.h"
unsigned t697_check_scale(void) {
    unsigned char buf[256];
    const unsigned modes[4] = {1u, 2u, 3u, 4u};
    const unsigned ex[4] = {799u, 639u, 479u, 399u};
    const unsigned ey[4] = {479u, 383u, 287u, 239u};
    const unsigned mx[4] = {400u, 320u, 240u, 200u};
    const unsigned my[4] = {240u, 192u, 144u, 120u};
    for (unsigned i = 0u; i < 4u; i++) {
        g_irm = modes[i];
        size_t n = touch681_plain(buf, 1u, t681_code(T681_DOWN, 799u, 479u));
        unsigned char *sl = buf + (n - sizeof(hid681_body)) + HID681_AT;
        unsigned gx = sl[2] | ((unsigned)sl[3] << 8);
        unsigned gy = sl[4] | ((unsigned)sl[5] << 8);
        if (gx != ex[i] || gy != ey[i]) return 10u + i;
        n = touch681_plain(buf, 2u, t681_code(T681_MOVE, 400u, 240u));
        sl = buf + (n - sizeof(hid681_body)) + HID681_AT;
        gx = sl[2] | ((unsigned)sl[3] << 8);
        gy = sl[4] | ((unsigned)sl[5] << 8);
        if (gx != mx[i] || gy != my[i]) return 20u + i;
    }
    return 0u;
}
''', encoding="utf-8")
        obj = td / "t697.o"
        elf = td / "t697.elf"
        ld = td / "t697.ld"
        ld.write_text("ENTRY(t697_check_scale)\nSECTIONS { .text 0x100000 : { *(.text*) *(.rodata*) } .data : { *(.data*) } .bss (NOLOAD) : { *(.bss*) *(COMMON) } }\n", encoding="ascii")
        build.compile_arm(str(tc), obj, "-I", str(ROOT / "net633"), "-I", str(ROOT / "driver/iphone/edge264_wince"), "-O2", "-Wall", "-Werror", "-Wno-unused-function", "-Wno-unused-variable")
        subprocess.run([str(build.zig), "ld.lld", "-T", str(ld), "--gc-sections", "-e", "t697_check_scale", "-o", str(elf), str(obj)], check=True)
        self.assertEqual(ArmElf(elf).call("t697_check_scale"), 0)


class TestReport697AndStage(unittest.TestCase):
    def test_report697_verdict_and_isolation(self):
        sample = (ROOT / "release/SD695/CEProbe/QH11.TXT").read_text("utf-16le").lstrip("\ufeff")
        lines = sample.strip().splitlines()
        self.assertEqual(lines[0], report695.HEADER)
        import test_sd688
        lines = [report695.HEADER, *test_sd688.TestReport688AndStage()._sample_688_report().splitlines()[1:]]
        lines[-2:-2] = ['lwDiag697=3,2,2,10,20,30,40,5','lwA696Boot=0,1,1,1,0','lwI696Pad=1,2,3']
        r697 = "\r\n".join([report697.HEADER, *lines[1:]])
        self.assertEqual(pair_check._assess(r697, details673=False), report697.VERDICT)
        det = pair_check._assess(r697, details673=True)
        self.assertTrue(det.startswith(report697.VERDICT + "\n"))
        # Strict version isolation
        self.assertEqual(report695.summary([report697.HEADER, *lines[1:]], pair_check.LAB_FIELDS), "WRONG_VERSION")
        self.assertEqual(report697.summary(lines, pair_check.LAB_FIELDS), "WRONG_VERSION")
        bad_hdr = [report697.PREFIX + "wrong", *lines[1:]]
        self.assertEqual(pair_check._assess("\r\n".join(bad_hdr), details673=False), "MIXED_REPORT")

    def test_staged_package_if_present(self):
        stage = os.environ.get("SD697_QA_STAGE")
        if not stage:
            self.skipTest("SD697_QA_STAGE not set")
        exe_h, hlp_h = build_sd697.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)


if __name__ == "__main__":
    unittest.main()
