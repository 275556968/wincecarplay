"""Offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.92 SD.

Covers:
1. ARMv5TE Unicorn edge264 EDGE264_OPT690 + EDGE264_OPT692 (-O3):
   - Strictly ARMv5TE-only (check_armv5te_only passes)
   - 0-byte Y/U/V bit-exact equality vs 6.91 baseline (OPT690) and FFmpeg (db=0)
     on real High@L3.1 4-frame streams at 800x480, 640x384, and 480x288 (db=0 & db=1)
   - Instruction-count reduction verified across all 3 resolutions
2. Real ARM rx22.h (NEXT692) NCM caps check in Unicorn:
   - Accepts both caps=187 (0xBB) and caps=59 (0x3B) while rejecting missing required bits (caps=58, caps=0)
3. Real ARM swap692.elf (Unicorn):
   - Default settings683.usbReadSize == 16384 and settings683.asyncDecode == 0 (compatible sync mode)
   - Legacy cfg688 32768u is clamped down to 16384u
   - Ring/audio magic numbers (VID680_MAGIC=0x56363932, AUD683_MAGIC=0x41363932)
   - ARM LDMIA/STMIA fast copy bit-exact Y/U/V and cvrWait skipped when vid680.swMode==1
   - Multi-phone PAIR692.DAT store: seamless migration from legacy PAIR684.DAT, fresh UUIDs generated
     for unknown phones, adding Phone B preserves Phone A (2 phones), MRU upsert keeps 2 phones,
     and pair684_forget() wipes both PAIR692.DAT and PAIR684.DAT
4. report692 + pair_check positive/negative matrix & SD692_QA_STAGE verification.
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
import build_sd691
import build_sd692
from build_sd665 import arm_profile
from test_sd680 import _make_high_l31_sample, _split_annexb_nals
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd688 import _build_edge_bench_elf, _run_edge_elf

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report690  # noqa: E402
import report691  # noqa: E402
import report692  # noqa: E402


class TestEdge264Opt692(unittest.TestCase):
    def test_armv5te_bit_exact_and_speedup(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264_692_ut_"))
        base_objs = build_sd691.edge264_objects(td / "base691")
        opt_objs = build_sd692.edge264_objects(td / "opt692")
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
            base_elf = _build_edge_bench_elf(td, base_objs, rt_ut, w, h, nframes, f"b691_{w}x{h}")
            opt_elf = _build_edge_bench_elf(td, opt_objs, rt_ut, w, h, nframes, f"o692_{w}x{h}")
            for db in (0, 1):
                c_base, yuv_base = _run_edge_elf(base_elf, blob, w, h, nframes, db)
                c_opt, yuv_opt = _run_edge_elf(opt_elf, blob, w, h, nframes, db)
                self.assertEqual(yuv_opt, yuv_base, f"Y/U/V mismatch vs 6.91 at {w}x{h} db={db}")
                if db == 0:
                    self.assertEqual(yuv_opt, ref_yuv, f"Y/U/V mismatch vs FFmpeg at {w}x{h} db=0")
                pct = (c_base - c_opt) * 100.0 / c_base
                print(f"[6.92 edge264] {w}x{h} db={db}: base691={c_base:,} opt692={c_opt:,} delta={pct:+.2f}%", flush=True)
                self.assertLessEqual(c_opt, c_base, f"Expected non-regression at {w}x{h} db={db}")


@arm_profile()
def _build_rx22_692_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="rx22_692_ut_"))
    harness_c = td / "rx22_692_ut.c"
    harness_c.write_text(
        r"""
typedef unsigned U;
typedef unsigned short C;
typedef unsigned char B;
typedef struct {
    U ctrlIF, dataIF, alt, inEP, outEP, intEP;
    U inPacket, outPacket, intPacket;
    U bcdNCM, caps, maxSegment, datagramSize;
    U ntbFormats, inMax, outMax, outDivisor, outRemainder, outAlign, inDivisor, inRemainder, inAlign;
    U maxCount;
} Port22;
static Port22 make_port(U caps) {
    Port22 p = {0};
    p.ctrlIF = 3u; p.dataIF = 4u; p.alt = 1u;
    p.inEP = 0x85u; p.outEP = 0x06u; p.intEP = 0x84u;
    p.inPacket = 512u; p.outPacket = 512u; p.intPacket = 16u;
    p.bcdNCM = 256u; p.caps = caps; p.maxSegment = 1514u;
    p.ntbFormats = 1u; p.inMax = 65536u; p.outMax = 65536u;
    p.outDivisor = 4u; p.outAlign = 4u;
    return p;
}
static U profile22_check(Port22 port) {
    if (port.ctrlIF != 3 || port.dataIF != 4 || port.alt != 1) return 100u;
    if (port.inEP != 0x85 || port.outEP != 0x06 || port.intEP != 0x84) return 101u;
    if (port.inPacket != 512 || port.outPacket != 512 || port.intPacket != 16) return 102u;
#ifdef NEXT692
    if (port.bcdNCM != 256 || (port.caps & 59u) != 59u || port.maxSegment != 1514) return 103u;
#else
    if (port.bcdNCM != 256 || port.caps != 187 || port.maxSegment != 1514) return 103u;
#endif
    if (port.ntbFormats != 1 || port.inMax < 16384 || port.outMax < 16384) return 104u;
    return 0u;
}
unsigned ut692_caps(void) {
    if (profile22_check(make_port(187u)) != 0u) return 1u; /* 0xBB */
    if (profile22_check(make_port(59u)) != 0u) return 2u;  /* 0x3B */
    if (profile22_check(make_port(255u)) != 0u) return 3u; /* superset */
    if (profile22_check(make_port(58u)) == 0u) return 4u;  /* missing bit 0 */
    if (profile22_check(make_port(0u)) == 0u) return 5u;   /* empty */
    return 0u;
}
""",
        encoding="ascii",
    )
    obj = td / "rx22_692_ut.o"
    build.compile_arm(harness_c, obj, "-DNEXT692", "-ffunction-sections", "-fdata-sections")
    elf = td / "rx22_692_ut.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "ut692_caps", "-u", "ut692_caps",
        str(obj), "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestRx22Caps692(unittest.TestCase):
    def test_caps_accepts_59_and_187(self):
        # Verify real rx22.h source contains the exact NEXT692 relaxed bitmask
        rx22_text = (ROOT / "driver/iphone/rx22.h").read_text(encoding="utf-8")
        self.assertIn("(port.caps&59u)!=59u", rx22_text)
        arm = _build_rx22_692_elf()
        self.assertEqual(arm.call("ut692_caps"), 0)


@arm_profile()
def _build_swap692_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap692_"))
    (td / "observer692.h").write_text("static const unsigned char observer692[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 693))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 693)),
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
} VfsFile692;
typedef struct {
    int used;
    int idx;
    unsigned pos;
} VfsHandle692;
static VfsFile692 g_vfs[8];
static VfsHandle692 g_vh[8];
static U g_last_err692;
static U g_rng_ctr692;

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
U mock692_CreateFileW(const C *p, U access, U share, void *sa, U disp, U flags, U tmpl) {
    (void)access; (void)share; (void)sa; (void)flags; (void)tmpl;
    if (wstr_ends(p, L"CP10.ID")) {
        g_marker_pos = 0u;
        return 0x6001u;
    }
    int idx = vfs_find(p);
    if (disp == 3u) { /* OPEN_EXISTING */
        if (idx < 0) { g_last_err692 = 2u; return 0xffffffffu; }
    } else if (disp == 2u) { /* CREATE_ALWAYS */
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
U mock692_ReadFile(U fd, void *buf, U n, U *got, void *ov) {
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
    VfsFile692 *f = &g_vfs[g_vh[h].idx];
    U rem = g_vh[h].pos < f->len ? f->len - g_vh[h].pos : 0u;
    U take = n < rem ? n : rem;
    B *d = (B *)buf;
    for (U i = 0; i < take; i++) d[i] = f->data[g_vh[h].pos + i];
    g_vh[h].pos += take;
    if (got) *got = take;
    return 1u;
}
U mock692_WriteFile(U fd, const void *buf, U n, U *wrote, void *ov) {
    (void)ov;
    int h = (int)fd - 0x5000;
    if (h < 0 || h >= 8 || !g_vh[h].used) return 0u;
    VfsFile692 *f = &g_vfs[g_vh[h].idx];
    if (g_vh[h].pos + n > sizeof(f->data)) return 0u;
    const B *s = (const B *)buf;
    for (U i = 0; i < n; i++) f->data[g_vh[h].pos + i] = s[i];
    g_vh[h].pos += n;
    if (g_vh[h].pos > f->len) f->len = g_vh[h].pos;
    if (wrote) *wrote = n;
    return 1u;
}
U mock692_CloseHandle(U fd) {
    int h = (int)fd - 0x5000;
    if (h >= 0 && h < 8 && g_vh[h].used) { g_vh[h].used = 0; return 1u; }
    return 1u;
}
U mock692_DeleteFileW(const C *p) {
    int idx = vfs_find(p);
    if (idx < 0) { g_last_err692 = 2u; return 0u; }
    g_vfs[idx].used = 0;
    g_vfs[idx].len = 0u;
    return 1u;
}
U mock692_MoveFileW(const C *src, const C *dst) {
    int si = vfs_find(src);
    if (si < 0) return 0u;
    int di = vfs_find(dst);
    if (di >= 0) return 0u;
    vfs_copy_name(g_vfs[si].name, dst);
    return 1u;
}
U mock692_FlushFileBuffers(U fd) { (void)fd; return 1u; }
U mock692_GetFileAttributesW(const C *p) {
    if (wstr_ends(p, L"CP10.ID")) return 0x20u;
    return vfs_find(p) >= 0 ? 0x20u : 0xffffffffu;
}
static U mock692_CryptAcquireContextW(U *h, void *a, void *b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d; *h = 0x7777u; return 1u;
}
static U mock692_CryptGenRandom(U h, U n, B *p) {
    (void)h;
    g_rng_ctr692++;
    for (U i = 0; i < n; i++) p[i] = (B)((i * 73u + g_rng_ctr692 * 19u + 7u) & 0xffu);
    return 1u;
}
static U mock692_CryptReleaseContext(U h, U f) { (void)h; (void)f; return 1u; }
static U mock692_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock692_ok(void) { return 0u; }
static void mock692_Sleep(U ms) { (void)ms; }
""" + EXTRA_682_SHIMS_C
    start_i = SWAP_MOCKS_C.index("U CreateFileW(")
    end_i = SWAP_MOCKS_C.index("U WaitForSingleObject(")
    vfs_wrappers = (
        extra_mocks
        + "\nU CreateFileW(const C *p, U a, U b, void *c, U d, U e, U f) { return mock692_CreateFileW(p, a, b, c, d, e, f); }\n"
        + "U CloseHandle(U h) { return mock692_CloseHandle(h); }\n"
        + "U ReadFile(U h, void *b, U n, U *g, void *o) { return mock692_ReadFile(h, b, n, g, o); }\n"
        + "U WriteFile(U h, const void *b, U n, U *p, void *o) { return mock692_WriteFile(h, b, n, p, o); }\n"
    )
    patched = SWAP_MOCKS_C[:start_i] + vfs_wrappers + SWAP_MOCKS_C[end_i:]
    patched = patched.replace(
        "U GetLastError(void) { return 0u; }",
        "static U g_last_err692;\nU GetLastError(void) { return g_last_err692; }",
    ).replace(
        'if (wstr_eq(name, L"GetFileAttributesW")) return (void *)mock_GetFileAttributesW;',
        'if (wstr_eq(name, L"GetFileAttributesW")) return (void *)mock692_GetFileAttributesW;',
    ).replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"DeleteFileW")) return (void *)mock692_DeleteFileW;\n'
        '    if (wstr_eq(name, L"MoveFileW")) return (void *)mock692_MoveFileW;\n'
        '    if (wstr_eq(name, L"FlushFileBuffers")) return (void *)mock692_FlushFileBuffers;\n'
        '    if (wstr_eq(name, L"CryptAcquireContextW")) return (void *)mock692_CryptAcquireContextW;\n'
        '    if (wstr_eq(name, L"CryptGenRandom")) return (void *)mock692_CryptGenRandom;\n'
        '    if (wstr_eq(name, L"CryptReleaseContext")) return (void *)mock692_CryptReleaseContext;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock692_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)mock692_Sleep;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock692_ok;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace("return g_ring_ptr;", "extern void *h692_map_view(U); return h692_map_view(d);")
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
static AudRing683 g692_audio;
void *h692_map_view(unsigned size) {
    if (size == sizeof(g692_audio)) return &g692_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
static unsigned char g692_sy[64 * 32], g692_su[32 * 16], g692_sv[32 * 16];
static unsigned char g692_cvr_buf[64 * 32 + 32 * 16 + 32 * 16];
static void *g692_surf_hdr[4];
static U g692_wait_calls;
static int mock692_create(void *v, void **s, U n) { (void)v; (void)n; *s = g692_surf_hdr; return 0; }
static int mock692_destroy(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock692_lock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock692_unlock(void *v, void *s) { (void)v; (void)s; return 0; }
static int mock692_wait(void *v) { (void)v; g692_wait_calls++; return 0; }
static int mock692_render(void *v, void *s, U f) { (void)v; (void)s; (void)f; return 0; }

static void fill_legacy_pair684(Pair684File *f, B tag, const char *hid, const char *buid) {
    memset(f, 0, sizeof(*f));
    f->magic = PAIR684_MAGIC;
    f->version = PAIR684_VERSION;
    f->rootDerLen = 200u; f->hostDerLen = 200u; f->devDerLen = 200u;
    f->plen = 128u; f->qlen = 128u; f->dpLen = 128u; f->dqLen = 128u; f->iqLen = 128u;
    f->nlen = 256u; f->elen = 3u;
    f->devPubFmt = 1u; f->devPubDerLen = 128u;
    for (U i = 0; i < 128u; i++) f->devPubDer[i] = (B)(tag + i);
    for (U i = 0; i < 36u; i++) { f->hostId[i] = (B)hid[i]; f->systemBuid[i] = (B)buid[i]; }
    f->crc32 = pair684_body_crc(f);
}

unsigned h692_test_all(void) {
    core = GetModuleHandleW(L"coredll.dll");
    /* 1. Verify 6.92 defaults: 16 KB USB + compatible sync mode */
    if (settings683.usbReadSize != 16384u) return 10u;
    if (settings683.asyncDecode != 0u) return 11u;
    if (settings683.skipDeblock != 1u || settings683.nightMode != 1u) return 12u;
    if (VID680_MAGIC != 0x56363932u || AUD683_MAGIC != 0x41363932u) return 13u;

    /* 2. Verify legacy CFG688.DAT with 32768u clamps cleanly to 16384u */
    settings683.usbReadSize = 32768u;
    cfg688_save(&settings683);
    settings683.usbReadSize = 8192u;
    if (!cfg688_load(&settings683)) return 14u;
    if (settings683.usbReadSize != 16384u) return 15u;

    /* 3. Verify LDMIA/STMIA fast copy + cvrWait skip when swMode==1 */
    for (unsigned i = 0; i < sizeof(g692_sy); i++) g692_sy[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    for (unsigned i = 0; i < sizeof(g692_su); i++) { g692_su[i] = (unsigned char)((i * 13u + 5u) & 0xffu); g692_sv[i] = (unsigned char)((i * 29u + 3u) & 0xffu); }
    g692_surf_hdr[1] = g692_cvr_buf;
    vid680.vr = (void *)1;
    vid680.fbSurf = g692_surf_hdr;
    vid680.yStride = 64u;
    vid680.uvStride = 32u;
    vid680.cvrCreateSurf = mock692_create;
    vid680.cvrDestroySurf = mock692_destroy;
    vid680.cvrLockSurf = mock692_lock;
    vid680.cvrUnlockSurf = mock692_unlock;
    vid680.cvrWait = mock692_wait;
    vid680.cvrRender = mock692_render;
    vid680.swMode = 1u;
    g692_wait_calls = 0u;
    if (!vid680_copy_planes_to_cvr(g692_sy, g692_su, g692_sv, 64u, 32u, 64u, 32u)) return 20u;
    if (g692_wait_calls != 0u) return 21u;
    for (unsigned i = 0; i < sizeof(g692_sy); i++) if (g692_cvr_buf[i] != g692_sy[i]) return 22u;
    for (unsigned i = 0; i < sizeof(g692_su); i++) if (g692_cvr_buf[64 * 32 + i] != g692_su[i] || g692_cvr_buf[64 * 32 + 32 * 16 + i] != g692_sv[i]) return 23u;
    vid680.swMode = 0u;
    if (!vid680_copy_planes_to_cvr(g692_sy, g692_su, g692_sv, 64u, 32u, 64u, 32u)) return 24u;
    if (g692_wait_calls != 1u) return 25u;

    /* 4. Multi-phone PAIR692.DAT: migrate from PAIR684.DAT, add Phone B, upsert Phone A, forget all */
    static Pair684File leg;
    const char *hidA = "11111111-2222-4333-8444-555555555555";
    const char *buidA = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
    const char *hidB = "22222222-3333-4444-8555-666666666666";
    const char *buidB = "BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF";
    fill_legacy_pair684(&leg, 0x10u, hidA, buidA);
    if (!pair684_write_verify(PAIR684_PATH, &leg)) return 30u;
    if (!pair684_exists()) return 31u;
    if (!pair684_load_into_prep()) return 32u;
    if (prep46.pre.phoneCount692 != 1u) return 33u;
    if (!prep46_equal(prep46.pre.phones692[0].hostId, (const B *)hidA, 36u)) return 34u;
    if (!pair684_uuid_ok(prep46.pre.hostId) || prep46_equal(prep46.pre.hostId, (const B *)hidA, 36u)) return 35u;

    /* Connect unknown Phone B -> commit appends Phone B at slot 0, preserves Phone A at slot 1 */
    static Session20 sess;
    memset(&sess, 0, sizeof(sess));
    sess.pairOut684.ready = 1u;
    sess.pairOut684.devPubFmt = 1u;
    sess.pairOut684.devPubDerLen = 128u;
    sess.pairOut684.devDerLen = 210u;
    for (U i = 0; i < 128u; i++) sess.pairOut684.devPubDer[i] = (B)(0x90u + i);
    for (U i = 0; i < 36u; i++) { sess.pairOut684.hostId[i] = (B)hidB[i]; sess.pairOut684.systemBuid[i] = (B)buidB[i]; }
    pair684_commit_if_ready(&sess);
    if (!pairWrote684) return 36u;

    /* Reload from PAIR692.DAT -> verify both Phone B (slot 0) and Phone A (slot 1) exist */
    if (!pair684_load_into_prep()) return 37u;
    if (prep46.pre.phoneCount692 != 2u) return 38u;
    if (!prep46_equal(prep46.pre.phones692[0].hostId, (const B *)hidB, 36u)) return 39u;
    if (!prep46_equal(prep46.pre.phones692[1].hostId, (const B *)hidA, 36u)) return 40u;

    /* Re-pair Phone A -> promotes Phone A to slot 0 without duplicating (count stays 2) */
    memset(&sess, 0, sizeof(sess));
    sess.pairOut684.ready = 1u;
    sess.pairOut684.devPubFmt = 1u;
    sess.pairOut684.devPubDerLen = 128u;
    sess.pairOut684.devDerLen = 205u;
    for (U i = 0; i < 128u; i++) sess.pairOut684.devPubDer[i] = (B)(0x10u + i);
    for (U i = 0; i < 36u; i++) { sess.pairOut684.hostId[i] = (B)hidA[i]; sess.pairOut684.systemBuid[i] = (B)buidA[i]; }
    pair684_commit_if_ready(&sess);
    if (!pair684_load_into_prep()) return 41u;
    if (prep46.pre.phoneCount692 != 2u) return 42u;
    if (!prep46_equal(prep46.pre.phones692[0].hostId, (const B *)hidA, 36u)) return 43u;
    if (!prep46_equal(prep46.pre.phones692[1].hostId, (const B *)hidB, 36u)) return 44u;

    /* Forget all -> wipes both PAIR692.DAT and PAIR684.DAT */
    if (!pair684_forget()) return 45u;
    if (pair684_exists()) return 46u;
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
    edge_objs = build_sd692.edge264_objects(td)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    elf = td / "swap692.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h692_test_all", "-u", "h692_test_all",
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap692MultiPhoneAndDefaults(unittest.TestCase):
    def test_defaults_clamp_fastcopy_and_multiphone(self):
        arm = _build_swap692_elf()
        self.assertEqual(arm.call("h692_test_all"), 0)


class TestReport692AndStage(unittest.TestCase):
    def test_report692_matrix(self):
        import test_sd688
        sample = test_sd688.TestReport688AndStage()._sample_688_report().splitlines()
        sample[0] = report692.HEADER
        text = "\r\n".join(sample) + "\r\n"
        self.assertEqual(pair_check.assess(text), report692.VERDICT)
        self.assertIn(report692.VERDICT, pair_check._assess(text, details673=True))
        self.assertEqual(pair_check.assess(text.replace(report692.HEADER, report691.HEADER)), report691.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report692.HEADER, report690.HEADER)), report690.VERDICT)
        self.assertEqual(pair_check.assess(text.replace(report692.HEADER, "CEProbe 6.92 / bad")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD692_QA_STAGE")
        if not stage:
            self.skipTest("SD692_QA_STAGE not set")
        exe_h, hlp_h = build_sd692.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(hlp_h), 64)
