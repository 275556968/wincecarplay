"""Comprehensive ARMv4T Unicorn + end-to-end NCM/TCP/RTSP/HAP/Video + High@L3.1 bit-exact + report parser verification for CEProbe 6.80 SD."""
from fractions import Fraction
import hashlib
from ipaddress import IPv6Address
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest

import av
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import numpy as np
import pefile
from unicorn import UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import build
import build_sd680
from driver.iphone.mock630 import block as ncm_block
from net632.test_receiver import checksum as ipv6_checksum
from test_h264test import OEM_DIR, STREAM_PATH, align, call_arm
import test_pair649 as t49
from test_screen676 import hkdf_sha512_32, make_avcc, make_nal_frame, make_wire_msg

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report676  # noqa: E402


def _make_high_l31_sample(width=800, height=480, frames=4):
    """Encode a real 800x480 H.264 High@L3.1 CABAC+8x8 (bf=0) stream via PyAV and return (aus_annexb, ref_yuv_planes)."""
    codec = av.codec.CodecContext.create("libx264", "w")
    codec.width = width
    codec.height = height
    codec.pix_fmt = "yuv420p"
    codec.time_base = Fraction(1, 30)
    codec.options = {
        "profile": "high",
        "level": "3.1",
        "preset": "veryfast",
        "tune": "zerolatency",
        "bf": "0",
        "refs": "2",
        "cabac": "1",
        "8x8dct": "1",
        "annexb": "1",
        "repeat-headers": "0",
    }
    raw_stream = bytearray()
    aus = []
    # Rich UI-like moving rectangles, gradients, and sharp lines (exercises intra 4x4/8x8, inter P, CABAC, deblocking)
    yy, xx = np.mgrid[0:height, 0:width]
    for i in range(frames):
        y_img = ((xx * 255 // width) // 2 + (yy * 255 // height) // 2).astype(np.uint8)
        # Moving bright card (sharp UI borders)
        x0 = 80 + i * 44
        y0 = 70 + i * 18
        y_img[y0:y0 + 140, x0:x0 + 220] = 220
        y_img[y0 + 12:y0 + 128, x0 + 12:x0 + 208] = 32
        y_img[y0 + 40:y0 + 88:8, x0 + 24:x0 + 196] = 240
        u_img = np.full((height // 2, width // 2), 112 + i * 6, dtype=np.uint8)
        v_img = np.full((height // 2, width // 2), 144 - i * 5, dtype=np.uint8)
        u_img[y0 // 2:(y0 + 140) // 2, x0 // 2:(x0 + 220) // 2] = 190
        v_img[y0 // 2:(y0 + 140) // 2, x0 // 2:(x0 + 220) // 2] = 75
        vf = av.VideoFrame(width, height, "yuv420p")
        vf.planes[0].update(y_img)
        vf.planes[1].update(u_img)
        vf.planes[2].update(v_img)
        vf.pts = i
        pkts = codec.encode(vf)
        au = b"".join(bytes(p) for p in pkts)
        if au:
            aus.append(au)
            raw_stream.extend(au)
    for p in codec.encode(None):
        au = bytes(p)
        if au:
            aus.append(au)
            raw_stream.extend(au)
    assert len(aus) == frames, f"expected {frames} AUs, got {len(aus)}"

    # Decode reference frames via PyAV
    dec = av.codec.CodecContext.create("h264", "r")
    refs = []
    for au in aus:
        for fr in dec.decode(av.Packet(au)):
            refs.append((
                np.frombuffer(fr.planes[0], np.uint8).reshape(fr.height, fr.planes[0].line_size)[:, :fr.width].copy(),
                np.frombuffer(fr.planes[1], np.uint8).reshape(fr.height // 2, fr.planes[1].line_size)[:, :fr.width // 2].copy(),
                np.frombuffer(fr.planes[2], np.uint8).reshape(fr.height // 2, fr.planes[2].line_size)[:, :fr.width // 2].copy(),
            ))
    for fr in dec.decode(None):
        refs.append((
            np.frombuffer(fr.planes[0], np.uint8).reshape(fr.height, fr.planes[0].line_size)[:, :fr.width].copy(),
            np.frombuffer(fr.planes[1], np.uint8).reshape(fr.height // 2, fr.planes[1].line_size)[:, :fr.width // 2].copy(),
            np.frombuffer(fr.planes[2], np.uint8).reshape(fr.height // 2, fr.planes[2].line_size)[:, :fr.width // 2].copy(),
        ))
    assert len(refs) == frames, f"expected {frames} ref frames, got {len(refs)}"
    return aus, refs, bytes(raw_stream)


def _split_annexb_nals(data):
    out = []
    n = len(data)
    i = 0
    starts = []
    while i + 3 <= n:
        if data[i] == 0 and data[i + 1] == 0 and data[i + 2] == 1:
            starts.append((i, 3))
            i += 3
        elif i + 4 <= n and data[i] == 0 and data[i + 1] == 0 and data[i + 2] == 0 and data[i + 3] == 1:
            starts.append((i, 4))
            i += 4
        else:
            i += 1
    for idx, (pos, sl) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else n
        nal = data[pos + sl:end].rstrip(b"\x00")
        if nal:
            out.append(nal)
    return out


def _annexb_to_avcc(annexb):
    out = bytearray()
    for nal in _split_annexb_nals(annexb):
        out += struct.pack(">I", len(nal)) + nal
    return bytes(out)


# ---------------------------------------------------------------------------
# Part 1: ARMv4T Unicorn harness for vid680_ring.h + vid680.h + edge264
# ---------------------------------------------------------------------------
VID_HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#define BAD 0xffffffffu

/* Leak-checking & zero-on-free mock WinCE LocalAlloc / LocalFree for edge264 */
#define HEAP_CAP (16u * 1024u * 1024u)
static B g_heap[HEAP_CAP] __attribute__((aligned(64)));
static struct { U off, len, used; } g_allocs[256];
static U g_heap_off = 0, g_alloc_cnt = 0, g_free_cnt = 0, g_alloc_live = 0, g_alloc_peak_bytes = 0, g_alloc_live_bytes = 0;

void *LocalAlloc(unsigned int flags, unsigned int bytes) {
    U sz = (bytes + 63u) & ~63u;
    if (sz == 0u) sz = 64u;
    if (g_heap_off + sz > HEAP_CAP) return 0;
    for (U i = 0; i < 256u; i++) {
        if (!g_allocs[i].used) {
            void *p = g_heap + g_heap_off;
            g_allocs[i].off = g_heap_off;
            g_allocs[i].len = bytes;
            g_allocs[i].used = 1u;
            g_heap_off += sz;
            g_alloc_cnt++;
            g_alloc_live++;
            g_alloc_live_bytes += bytes;
            if (g_alloc_live_bytes > g_alloc_peak_bytes) g_alloc_peak_bytes = g_alloc_live_bytes;
            if (flags & 0x0040u) memset(p, 0, bytes);
            return p;
        }
    }
    return 0;
}

void *LocalFree(void *mem) {
    if (!mem) return 0;
    uintptr_t off = (uintptr_t)((B *)mem - g_heap);
    for (U i = 0; i < 256u; i++) {
        if (g_allocs[i].used && g_allocs[i].off == off) {
            g_allocs[i].used = 0u;
            g_free_cnt++;
            g_alloc_live--;
            g_alloc_live_bytes -= g_allocs[i].len;
            return 0;
        }
    }
    return mem;
}

static int wstr_eq(const C *a, const C *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == 0 && *b == 0;
}

static U g_tick = 1000;
static U g_scenario = 0;
static U g_log[128];
static U g_log_n = 0;
static U g_proc_calls = 0;
static U g_hdr_calls = 0;
static U g_hdr_w = 854, g_hdr_h = 480;
static U g_last_y_stride = 0, g_last_uv_stride = 0, g_last_dst_w = 0, g_last_dst_h = 0;
static U g_last_proc_inlen = 0, g_last_proc_inlen2 = 0;
static U g_open_mode[4];
static U g_open_n = 0;
static U g_destroy_surf_calls = 0;
static U g_render_calls = 0;
static U g_bsm_loads = 0, g_h264_loads = 0, g_vr_loads = 0;

static void *g_mock_vr = (void *)0x55AA0001u;
static void *g_mock_dec1 = (void *)0x55AA0002u;
static void *g_mock_dec2 = (void *)0x55AA0003u;
static void *g_mock_surf = (void *)0x55AA0004u;

typedef struct { U tag; B *base; } MockFbSurf;
static MockFbSurf g_fb_surf;
static B g_fb_dst[960 * 480 * 3 / 2];
static B g_src_y[864 * 480];
static B g_src_u[432 * 240];
static B g_src_v[432 * 240];

static void log_ev(U id) {
    if (g_log_n < 128u) g_log[g_log_n++] = id;
}

static void field(const C *s, U n) { (void)s; (void)n; }
static void add(const C *s) { (void)s; }
static U GetTickCount(void) { g_tick += 3u; return g_tick; }

#include "net633/vid680_ring.h"
static VidRing680 g_ring_storage;

static U CreateFileMappingW(U a, void *b, U c, U d, U e, const C *name) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    return wstr_eq(name, VID680_MAP) ? 0x1001u : 0u;
}
static void *MapViewOfFile(U h, U a, U b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d;
    return (h == 0x1001u) ? &g_ring_storage : 0;
}
static U UnmapViewOfFile(void *p) { (void)p; return 1u; }
static U CloseHandle(U h) { (void)h; return 1u; }

static U mock_LoadLibraryW(const C *path) {
    if (wstr_eq(path, L"\\StaticStore\\I9\\BHVidRenderer.dll")) { g_vr_loads++; log_ev(1); return 0x2001u; }
    if (wstr_eq(path, L"\\StaticStore\\I9\\BHSurfMgr.dll")) { g_bsm_loads++; log_ev(2); return 0x2002u; }
    if (wstr_eq(path, L"\\StaticStore\\I9\\Filters\\h264decdll.dll")) { g_h264_loads++; log_ev(3); return 0x2003u; }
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
static void mock_cvr_delete(void *vr) { (void)vr; log_ev(24); }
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

static int mock_cvr_create_surf(void *vr, void **out, U count) {
    (void)vr; (void)count;
    log_ev(40);
    g_fb_surf.tag = 0x12345678u;
    g_fb_surf.base = g_fb_dst;
    *out = &g_fb_surf;
    return 0;
}
static int mock_cvr_destroy_surf(void *vr, void *surf) {
    (void)vr; (void)surf;
    g_destroy_surf_calls++;
    log_ev(45);
    return 0;
}
static int mock_cvr_lock_surf(void *vr, void *surf) { (void)vr; (void)surf; log_ev(41); return 0; }
static int mock_cvr_unlock_surf(void *vr, void *surf) { (void)vr; (void)surf; log_ev(42); return 0; }
static int mock_cvr_render(void *vr, void *surf, U flags) {
    (void)vr; (void)surf; (void)flags;
    g_render_calls++;
    log_ev(43);
    return 0;
}

static int mock_bsm_init(void *vr) { (void)vr; log_ev(11); return 0; }
static void mock_bsm_deinit(void) { log_ev(23); }
static int mock_bsm_out(void *surf, U flags) {
    (void)surf; (void)flags;
    log_ev(21);
    if (g_scenario == 2u) return -1;
    return 0;
}

static void *mock_h264_open(U a, U b, U useSurfMgr) {
    (void)a; (void)b;
    log_ev(12);
    if (g_open_n < 4u) g_open_mode[g_open_n++] = useSurfMgr;
    return useSurfMgr ? g_mock_dec1 : g_mock_dec2;
}
static int mock_h264_hdr(void *ctx, MockParam *p) {
    log_ev(13);
    g_hdr_calls++;
    if (!p->inBuf || p->inLen < 4u || p->inBuf[0] != 0 || p->inBuf[1] != 0 || p->inBuf[2] != 0 || p->inBuf[3] != 1)
        return -1;
    if (g_scenario == 1u && ctx == g_mock_dec1) {
        return -5;
    }
    p->width = g_hdr_w;
    p->height = g_hdr_h;
    return 0;
}
static int mock_h264_proc(void *ctx, MockParam *p) {
    (void)ctx;
    g_proc_calls++;
    log_ev(18);
    if (g_scenario == 0u) {
        if (g_proc_calls == 1u) {
            g_last_proc_inlen = p->inLen;
            p->inLen = 64u;
            p->outSurf = g_mock_surf;
            return -11;
        }
        if (g_proc_calls == 2u) {
            g_last_proc_inlen2 = p->inLen;
            p->outSurf = g_mock_surf;
            return 0;
        }
        if (g_proc_calls == 3u) {
            p->outSurf = g_mock_surf;
            return -11;
        }
        if (g_proc_calls == 4u) {
            return -1;
        }
        p->outSurf = g_mock_surf;
        return 0;
    }
    if (g_scenario == 1u) {
        p->outSurf = 0;
        return 0;
    }
    if (g_scenario == 2u) {
        p->outSurf = (g_proc_calls == 1u) ? 0 : g_mock_surf;
        return 0;
    }
    p->outSurf = g_mock_surf;
    return 0;
}
static int mock_h264_surf_lock(void *ctx, U arg1, U flags, U outPlanes[3]) {
    (void)ctx; (void)arg1; (void)flags;
    log_ev(44);
    outPlanes[0] = (U)(uintptr_t)g_src_y;
    outPlanes[1] = (U)(uintptr_t)g_src_u;
    outPlanes[2] = (U)(uintptr_t)g_src_v;
    return 0;
}
static int mock_h264_surf_unlock(void *ctx) { (void)ctx; log_ev(46); return 0; }
static void mock_h264_close(void *ctx) { (void)ctx; log_ev(22); }

static void *GetProcAddressW(U h, const C *name) {
    if (h == 0x2001u) {
        if (wstr_eq(name, L"CVR_CreateVideoRender")) return (void *)mock_cvr_create;
        if (wstr_eq(name, L"CVR_DeleteVideoRender")) return (void *)mock_cvr_delete;
        if (wstr_eq(name, L"CVR_SetVideoFormat")) return (void *)mock_cvr_setfmt;
        if (wstr_eq(name, L"CVR_SetDisplayMode")) return (void *)mock_cvr_setdisp;
        if (wstr_eq(name, L"CVR_SetDstRect")) return (void *)mock_cvr_setdst;
        if (wstr_eq(name, L"CVR_SetRenderLayer")) return (void *)mock_cvr_setlayer;
        if (wstr_eq(name, L"CVR_WaitComplete")) return (void *)mock_cvr_wait;
        if (g_scenario != 0u) {
            if (wstr_eq(name, L"CVR_CreateSurface")) return (void *)mock_cvr_create_surf;
            if (wstr_eq(name, L"CVR_DestroySurface")) return (void *)mock_cvr_destroy_surf;
            if (wstr_eq(name, L"CVR_LockSurface")) return (void *)mock_cvr_lock_surf;
            if (wstr_eq(name, L"CVR_UnlockSurface")) return (void *)mock_cvr_unlock_surf;
            if (wstr_eq(name, L"CVR_Render")) return (void *)mock_cvr_render;
        }
    } else if (h == 0x2002u) {
        if (wstr_eq(name, L"BSM_Init")) return (void *)mock_bsm_init;
        if (wstr_eq(name, L"BSM_DeInit")) return (void *)mock_bsm_deinit;
        if (wstr_eq(name, L"BSM_OutputSurf")) return (void *)mock_bsm_out;
    } else if (h == 0x2003u) {
        if (wstr_eq(name, L"h264_dec_open")) return (void *)mock_h264_open;
        if (wstr_eq(name, L"h264_dec_header")) return (void *)mock_h264_hdr;
        if (wstr_eq(name, L"h264_dec_process")) return (void *)mock_h264_proc;
        if (wstr_eq(name, L"h264_dec_close")) return (void *)mock_h264_close;
        if (g_scenario != 0u) {
            if (wstr_eq(name, L"h264_dec_surface_lock")) return (void *)mock_h264_surf_lock;
            if (wstr_eq(name, L"h264_dec_surface_unlock")) return (void *)mock_h264_surf_unlock;
        }
    }
    return 0;
}

#include "driver/iphone/vid680.h"

uint32_t harness_entry(uint32_t op, uint32_t a1, uint32_t a2, uint32_t a3) {
    if (op == 0) {
        g_tick = 1000u; g_scenario = a1; g_log_n = 0; g_proc_calls = 0; g_hdr_calls = 0;
        g_open_n = 0; g_destroy_surf_calls = 0; g_render_calls = 0;
        g_vr_loads = g_bsm_loads = g_h264_loads = 0;
        g_heap_off = 0; g_alloc_cnt = g_free_cnt = g_alloc_live = g_alloc_peak_bytes = g_alloc_live_bytes = 0;
        memset(g_allocs, 0, sizeof(g_allocs));
        g_last_y_stride = g_last_uv_stride = g_last_dst_w = g_last_dst_h = 0;
        g_last_proc_inlen = g_last_proc_inlen2 = 0;
        g_hdr_w = 854u; g_hdr_h = 480u;
        memset(g_fb_dst, 0xAA, sizeof(g_fb_dst));
        for (U r = 0; r < 480u; r++)
            for (U c = 0; c < 864u; c++)
                g_src_y[r * 864u + c] = (B)((r * 7u + c * 3u) & 0xffu);
        for (U r = 0; r < 240u; r++)
            for (U c = 0; c < 432u; c++) {
                g_src_u[r * 432u + c] = (B)((0x40u + r + c * 5u) & 0xffu);
                g_src_v[r * 432u + c] = (B)((0x80u + r * 3u + c) & 0xffu);
            }
        return (uint32_t)vid680_open_ring();
    }
    if (op == 1) {
        vid680_store_sps_pps(&g_ring_storage, (const uint8_t *)a1, a2 & 0xffffu,
                             (const uint8_t *)a3, (a2 >> 16) & 0xffffu);
        return g_ring_storage.sps_gen;
    }
    if (op == 2) {
        return vid680_push_avcc(&g_ring_storage, (const uint8_t *)a1, a2, a3 & 0xffu, (a3 >> 8) & 1u);
    }
    if (op == 3) { vid680_poll(0x9001u); return 1u; }
    if (op == 4) { vid680_teardown(); return 1u; }
    if (op == 5) {
        switch (a1) {
            case 0: return vid680.flags;
            case 1: return vid680.ringOk;
            case 2: return vid680.pushed;
            case 3: return vid680.dropFull;
            case 4: return vid680.dropBig;
            case 5: return vid680.badNal;
            case 6: return vid680.hwInit;
            case 7: return vid680.initErr;
            case 8: return vid680.width;
            case 9: return vid680.height;
            case 10: return vid680.decOk;
            case 11: return vid680.decErr;
            case 12: return vid680.renOk;
            case 13: return vid680.renErr;
            case 14: return vid680.fbRenOk;
            case 15: return vid680.nullSurf;
            case 16: return vid680.drainCnt;
            case 17: return vid680.waitIdr;
            case 18: return g_log_n;
            case 19: return g_last_y_stride;
            case 20: return g_last_uv_stride;
            case 21: return g_last_dst_w;
            case 22: return g_last_dst_h;
            case 23: return g_last_proc_inlen;
            case 24: return g_last_proc_inlen2;
            case 25: return g_hdr_calls;
            case 26: return g_open_n;
            case 27: return g_open_mode[a2 & 3u];
            case 28: return g_destroy_surf_calls;
            case 29: return (uint32_t)vid680_active();
            case 30: {
                U nz = 0;
                for (U i = 0; i < sizeof(vid680Frame); i++) if (vid680Frame[i]) nz++;
                for (U i = 0; i < VID680_SPS_CAP; i++) if (g_ring_storage.sps[i]) nz++;
                for (U i = 0; i < VID680_PPS_CAP; i++) if (g_ring_storage.pps[i]) nz++;
                for (U i = 0; i < VID680_SLOTS; i++)
                    for (U j = 0; j < 256u; j++) if (g_ring_storage.slot[i].data[j]) nz++;
                return nz;
            }
            case 31: return g_ring_storage.slot[a2 & 7u].len;
            case 32: return g_ring_storage.dropped_big;
            case 33: return g_ring_storage.pushed;
            case 34: return g_render_calls;
            case 35: return g_vr_loads;
            case 36: return g_bsm_loads;
            case 37: return g_h264_loads;
            case 38: return g_alloc_live;
            case 39: return g_alloc_peak_bytes;
            case 40: return g_alloc_cnt;
            case 41: return g_free_cnt;
            case 42: return (U)(uintptr_t)g_fb_dst;
            case 43: {
                U nz = 0;
                for (U i = 0; i < g_heap_off; i++) if (g_heap[i]) nz++;
                return nz;
            }
        }
    }
    if (op == 6) return a1 < g_log_n ? g_log[a1] : 0xffffffffu;
    if (op == 7) { memcpy((void *)a3, g_ring_storage.slot[a1 & 7u].data, a2); return g_ring_storage.slot[a1 & 7u].len; }
    if (op == 8) {
        U bad = 0;
        const B *y = g_fb_dst;
        const B *u = g_fb_dst + 864u * 480u;
        const B *v = u + 432u * 240u;
        for (U r = 0; r < 480u; r++) {
            for (U c = 0; c < 854u; c++) if (y[r * 864u + c] != g_src_y[r * 864u + c]) bad++;
            for (U c = 854u; c < 864u; c++) if (y[r * 864u + c] != 0xAAu) bad++;
        }
        for (U r = 0; r < 240u; r++) {
            for (U c = 0; c < 427u; c++) {
                if (u[r * 432u + c] != g_src_u[r * 432u + c]) bad++;
                if (v[r * 432u + c] != g_src_v[r * 432u + c]) bad++;
            }
            for (U c = 427u; c < 432u; c++) {
                if (u[r * 432u + c] != 0xAAu) bad++;
                if (v[r * 432u + c] != 0xAAu) bad++;
            }
        }
        return bad;
    }
    if (op == 9) {
        vid680_report();
        return (uint32_t)vid680_active();
    }
    return 0;
}
'''


def _build_vid_harness():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="vid680_ut_"))
    c_path = td / "harness.c"
    c_path.write_text(VID_HARNESS_C, encoding="utf-8")
    obj = td / "harness.o"
    e_obj = ROOT / ".build/edge264_arm/edge264.o"
    rt_obj = ROOT / ".build/edge264_arm/edge264_rt.o"
    if not e_obj.exists() or not rt_obj.exists():
        build_sd680.edge264_objects()
        subprocess.run([
            str(build.zig), "cc", "-target", "arm-freestanding-eabi",
            "-mcpu=arm7tdmi", "-marm", "-O2", "-ffreestanding", "-fno-stack-protector",
            "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
            "-Wall", "-Werror", "-I", str(ROOT / "driver/iphone/edge264_wince"),
            "-c", str(ROOT / "driver/iphone/edge264_wince/edge264_rt.c"), "-o", str(rt_obj),
        ], check=True)
    elf = td / "harness.elf"
    build.compile_arm(
        c_path, obj,
        "-O2", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
        "-I", str(ROOT), "-I", str(ROOT / "net633"), "-I", str(ROOT / ".tools/edge264"),
    )
    subprocess.run(
        [str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
         "-e", "harness_entry", str(obj), str(e_obj), str(rt_obj), "-o", str(elf)],
        check=True,
    )
    return elf.read_bytes()


class VidArmRunner:
    STACK_TOP = 0x02E80000
    STACK_SIZE = 0x00010000  # Exact WinCE 6 64 KB stack budget
    SCRATCH = 0x02600000
    STOP_LR = 0x02F00000

    def __init__(self, elf_bytes):
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(0x00000000, 0x03000000)  # 48 MB for code + 16 MB heap + 2 MB ring + scratch + stack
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
        # Fill 64 KB stack with sentinel 0xCD to measure exact peak stack depth
        self.mu.mem_write(self.STACK_TOP - self.STACK_SIZE, b"\xCD" * self.STACK_SIZE)

    def max_stack_used(self):
        raw = bytes(self.mu.mem_read(self.STACK_TOP - self.STACK_SIZE, self.STACK_SIZE))
        for i, b in enumerate(raw):
            if b != 0xCD:
                return self.STACK_SIZE - i
        return 0

    def call(self, op, a1=0, a2=0, a3=0, count_insns=False):
        self.mu.reg_write(UC_ARM_REG_SP, self.STACK_TOP)
        self.mu.reg_write(UC_ARM_REG_LR, self.STOP_LR)
        self.mu.reg_write(UC_ARM_REG_R0, op & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R1, a1 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R2, a2 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R3, a3 & 0xffffffff)
        if count_insns:
            ctr = [0]
            def blk_hook(u, addr, size, ud):
                ctr[0] += size >> 2
            h = self.mu.hook_add(UC_HOOK_BLOCK, blk_hook)
            try:
                self.mu.emu_start(self.entry, self.STOP_LR)
            finally:
                self.mu.hook_del(h)
            return self.mu.reg_read(UC_ARM_REG_R0), ctr[0]
        self.mu.emu_start(self.entry, self.STOP_LR)
        return self.mu.reg_read(UC_ARM_REG_R0)

    def write(self, offset, data):
        addr = self.SCRATCH + offset
        self.mu.mem_write(addr, data)
        return addr

    def read(self, offset, length):
        return bytes(self.mu.mem_read(self.SCRATCH + offset, length))


# ---------------------------------------------------------------------------
# Part 2: Real compiled NET680SIM.DLL (port.c + pair649.c + lwIP + BearSSL)
# ---------------------------------------------------------------------------
def _build_net680_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net680sim_"))
    objects, lwflags = build_sd680.network_objects(stage)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    lib = ROOT / ".build/bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for f in (
        lib / "src/ec/ec_c25519_m31.c",
        lib / "src/symcipher/chacha20_ct.c",
        lib / "src/symcipher/poly1305_ctmul32.c",
        ROOT / "net633/pair649.c",
    ):
        obj = out / (f.stem + ".o")
        build.compile_arm(
            f, obj, "-ffunction-sections", "-fdata-sections",
            "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
            "-DNET664", "-DNET665", "-DNET667", "-DNET669", "-DNET670", "-DNET671",
            "-DNET672", "-DNET673", "-DNET674", "-DNET675", "-DNET676", "-DNET677",
            "-DNET678", "-DNET679", "-DNET680",
            "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"),
        )
        objects.append(obj)
    port_o = out / "port.o"
    build.compile_arm("net633/port.c", port_o, *lwflags, "-Dentry=unused633")
    objects.append(port_o)

    shim_c = stage / "sim_shim.c"
    shim_c.write_text(
        '#include "net633/first652_fields.h"\n'
        '#include "net633/postm4_670_fields.h"\n'
        '#include "net633/net680_fields.h"\n'
        '#include "net633/vid680_ring.h"\n'
        'void *memcpy(void *, const void *, unsigned);\n'
        'void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n'
        'unsigned get_base680(unsigned which) {\n'
        '  switch (which) {\n'
        '    case 0: return FIRST652_BASE;\n'
        '    case 1: return POSTM4_670_BASE;\n'
        '    case 2: return SCREEN676_BASE;\n'
        '    case 3: return CMD678_BASE;\n'
        '    case 4: return NET680_BASE;\n'
        '    case 5: return sizeof(VidRing680);\n'
        '    default: return 0xffffffffu;\n'
        '  }\n'
        '}\n'
        'int entry(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }\n',
        encoding="ascii",
    )
    exports = (
        "boot", "pump633", "stats633",
        "pair651_set_mfi", "pair651_clear_mfi",
        "pair680_set_seed", "port680_should_recover", "port680_reset_ctrl",
        "port680_note_recover_start", "port680_busy", "vid680_set_ring",
        "get_base680",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET680SIM", "-I", str(ROOT), "-I", str(ROOT / "net633"),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET680SIM.DLL"


PEER_MAC = bytes.fromhex("020000000003")
DUT_MAC = bytes.fromhex("021a2b3c4d5e")
PEER_IP = IPv6Address("fe80::4321").packed
DUT_IP = IPv6Address("fe80::2").packed
REG = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
HOST = 0x00810000
END = 0x00800FF0
RING_ADDR = 0x00A00000
SCRATCH = 0x00900000


def make_eth_ipv6(proto, payload, src_ip=PEER_IP, dst_ip=DUT_IP, src_mac=PEER_MAC, dst_mac=DUT_MAC):
    ip_hdr = struct.pack("!IHBB", 6 << 28, len(payload), proto, 64) + src_ip + dst_ip
    return dst_mac + src_mac + b"\x86\xdd" + ip_hdr + payload


def make_tcp_eth(sport, dport, seq, ack, flags, payload=b"", win=49152, src_mac=PEER_MAC, dst_mac=DUT_MAC):
    seg = bytearray(struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, 0x50, flags, win, 0, 0) + payload)
    ck = ipv6_checksum(PEER_IP, DUT_IP, 6, seg)
    struct.pack_into("!H", seg, 16, ck)
    return make_eth_ipv6(6, bytes(seg), src_mac=src_mac, dst_mac=dst_mac)


def make_ncm1_early(frame_bytes):
    # NTH16(12) + NCM1(24: hdr 8 + slot0 + early {0,0} + unused slot + final {0,0}) = 36
    dgram_off = 36
    pad = (-len(frame_bytes)) % 4
    total = dgram_off + len(frame_bytes) + pad
    buf = bytearray(total)
    struct.pack_into("<4sHHHH4sHH", buf, 0, b"NCMH", 12, 1, total, 12, b"NCM1", 24, 0)
    struct.pack_into("<HH", buf, 20, dgram_off, len(frame_bytes))
    buf[dgram_off:dgram_off + len(frame_bytes)] = frame_bytes
    return bytes(buf)


def ncm_exact_512_block(frame_bytes):
    hdr = bytearray(28)
    dgram_off = 28
    assert dgram_off + len(frame_bytes) <= 512
    struct.pack_into("<4sHHHH4sHH", hdr, 0, b"NCMH", 12, 1, 512, 12, b"NCM0", 16, 0)
    struct.pack_into("<HH", hdr, 20, dgram_off, len(frame_bytes))
    buf = bytes(hdr) + frame_bytes + bytes(512 - dgram_off - len(frame_bytes))
    assert len(buf) == 512
    return buf


class Model680:
    def __init__(self, image: Path, base=0x10000000, seed=None, attach_ring=False, mfi=None):
        pe = pefile.PE(str(image))
        assert pe.OPTIONAL_HEADER.Subsystem == 9 and pe.FILE_HEADER.Machine == 0x1c0
        if base != pe.OPTIONAL_HEADER.ImageBase:
            pe.relocate_image(base)
        self.exports = {s.name.decode(): base + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base, pe.get_memory_mapped_image())
        u.mem_map(0x00800000, 0x00080000)
        u.mem_map(SCRATCH, 0x00040000)
        u.mem_map(RING_ADDR, 0x00400000)

        self.apis = {}
        for i, item in enumerate(pe.DIRECTORY_ENTRY_IMPORT[0].imports):
            stub = 0x00800100 + 4 * i
            self.apis[stub] = item.name.decode()
            u.mem_write(item.address, struct.pack("<I", stub))
        for i in (29, 32, 33, 35, 36):
            stub = 0x00800200 + 4 * i
            self.apis[stub] = i
            u.mem_write(HOST + i * 4, struct.pack("<I", stub))
        u.hook_add(UC_HOOK_CODE, self.hook, begin=0x00800100, end=0x00800400)

        self.in_req = None
        self.out_req = None
        self.in_queue = []
        self.tx_frames = []
        self.now = 1000
        self.ring_size = self.call("get_base680", 5)
        self.base_first652 = self.call("get_base680", 0)
        self.base_p670 = self.call("get_base680", 1)
        self.base_scr676 = self.call("get_base680", 2)
        self.base_cmd678 = self.call("get_base680", 3)
        self.base_net680 = self.call("get_base680", 4)

        if seed is not None:
            self.call("pair680_set_seed", seed)
        if attach_ring:
            u.mem_write(RING_ADDR, struct.pack("<I", 0x56363830))
            self.call("vid680_set_ring", RING_ADDR)

        u.mem_write(HOST + 256, DUT_MAC)
        assert self.call("boot", 4, HOST + 256) == 0
        if mfi is not None:
            cert, priv = mfi
            u.mem_write(SCRATCH + 0x1000, cert)
            u.mem_write(SCRATCH + 0x2000, priv)
            self.call("pair651_set_mfi", SCRATCH + 0x1000, len(cert), SCRATCH + 0x2000)
        self.step(5)

    def hook(self, u, pc, size, user):
        name = self.apis[pc]
        a, b, c, d = [u.reg_read(r) for r in REG]
        ret = 1
        if name == "memset":
            u.mem_write(a, bytes([b & 255]) * c)
            ret = a
        elif name == "memcmp":
            ret = int(u.mem_read(a, c) != u.mem_read(b, c))
        elif name == "memcpy" or name == "memmove":
            u.mem_write(a, bytes(u.mem_read(b, c)))
            ret = a
        elif name == "strlen":
            ln = 0
            while u.mem_read(a + ln, 1)[0] != 0:
                ln += 1
            ret = ln
        elif name == "wall653":
            ret = self.now
        elif name == 29:
            length, ptr, zero = struct.unpack("<3I", u.mem_read(u.reg_read(UC_ARM_REG_SP), 12))
            assert not (b or c or zero)
            if a == 5:
                assert self.in_req is None and d == 0x380
                self.in_req = (7001, length, ptr)
                ret = 7001
            elif a == 6:
                assert self.out_req is None and d == 0x100
                data = bytes(u.mem_read(ptr, length))
                self.out_req = (7002, len(data), ptr, data)
                self._parse_tx_ntb(data)
                ret = 7002
            else:
                raise AssertionError(f"bad pipe {a}")
        else:
            req_id = a
            if req_id == 7001:
                assert self.in_req is not None
                if name == 32:
                    ret = 1 if self.in_queue else 0
                elif name == 33:
                    _, max_len, ptr = self.in_req
                    chunk = self.in_queue.pop(0)
                    assert len(chunk) <= max_len
                    u.mem_write(ptr, chunk)
                    u.mem_write(b, struct.pack("<I", len(chunk)))
                    u.mem_write(c, bytes(4))
                elif name == 35:
                    ret = 1
                elif name == 36:
                    self.in_req = None
            elif req_id == 7002:
                assert self.out_req is not None
                if name == 32:
                    ret = 1
                elif name == 33:
                    _, n, _, _ = self.out_req
                    u.mem_write(b, struct.pack("<I", n))
                    u.mem_write(c, bytes(4))
                elif name == 35:
                    ret = 1
                elif name == 36:
                    self.out_req = None
            else:
                raise AssertionError(f"unknown req {req_id}")
        u.reg_write(UC_ARM_REG_R0, ret)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def _parse_tx_ntb(self, b):
        if len(b) < 28 or b[:4] != b"NCMH":
            return
        nd = struct.unpack_from("<H", b, 10)[0]
        while nd:
            nlen = struct.unpack_from("<H", b, nd + 4)[0]
            for i in range(8, nlen - 4, 4):
                off, ln = struct.unpack_from("<HH", b, nd + i)
                if not off and not ln:
                    break
                eth = b[off:off + ln]
                if len(eth) >= 54 and eth[12:14] == b"\x86\xdd":
                    proto = eth[20]
                    pos = 54
                    while proto == 0:
                        proto = eth[pos]
                        pos += 8 * (1 + eth[pos + 1])
                    l4 = eth[pos:]
                    if proto == 6 and len(l4) >= 20:
                        sp, dp, seq, ack, dof, fl = struct.unpack_from("!HHIIBB", l4, 0)
                        hl = (dof >> 4) * 4
                        self.tx_frames.append(("tcp", sp, dp, seq, ack, fl, l4[hl:]))
                    elif proto == 17 and len(l4) >= 8:
                        sp, dp, ulen, _ = struct.unpack_from("!HHHH", l4, 0)
                        self.tx_frames.append(("udp", sp, dp, 0, 0, 0, l4[8:ulen]))
                    elif proto == 58:
                        self.tx_frames.append(("icmp6", 0, 0, 0, 0, l4[0], l4))
            nd = struct.unpack_from("<H", b, nd + 6)[0]

    def call(self, name, *args):
        u = self.u
        sp = 0x0087F000
        for r, v in zip(REG, args):
            u.reg_write(r, v & 0xffffffff)
        if len(args) > 4:
            u.mem_write(sp, struct.pack("<I", args[4] & 0xffffffff))
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, END)
        u.emu_start(self.exports[name], END, count=300000000)
        assert u.reg_read(UC_ARM_REG_PC) == END, f"{name} did not return cleanly"
        return struct.unpack("<i", struct.pack("<I", u.reg_read(UC_ARM_REG_R0)))[0]

    def step(self, dt=5, stop=0):
        self.now = (self.now + dt) & 0xffffffff
        return self.call("pump633", HOST, 5, 6, self.now, stop)

    def feed_ncm(self, raw_bytes, dt=5):
        self.in_queue.append(raw_bytes)
        rc = self.step(dt)
        assert rc == 0, f"pump633 returned {rc}"
        for _ in range(8):
            rc = self.step(2)
            assert rc == 0, f"pump633 drain returned {rc}"

    def stat(self, i):
        return self.call("stats633", i)

    def n680(self):
        names = (
            "Flags", "ReasmBlocks", "SplitWaits", "Resyncs", "NdpEarly",
            "CtrlResets", "RecoverStarts", "PeerTimingPort", "NtpReqTx", "EvRxReply",
        )
        return {k: self.stat(self.base_net680 + i) & 0xffffffff for i, k in enumerate(names)}

    def d676(self):
        names = (
            "Flags", "KeyReady", "ConnIdOk", "AvccOk", "Profile", "Level",
            "NalLenSize", "SpsCount", "PpsCount", "SpsBytes", "PpsBytes",
            "DecOk", "DecFail", "TooBig", "PlainBytes", "MaxFrameBytes",
            "NalWalkOk", "NalWalkErr", "IdrFrames", "NonIdrFrames",
        )
        return {k: self.stat(self.base_scr676 + i) & 0xffffffff for i, k in enumerate(names)}

    def read_ring_slot(self, idx):
        off = 44 + 128 + 128 + idx * (8 + 262144)
        slen, sflags = struct.unpack("<II", self.u.mem_read(RING_ADDR + off, 8))
        return slen, sflags, bytes(self.u.mem_read(RING_ADDR + off + 8, slen))

    def ring_pushed(self):
        return struct.unpack("<I", self.u.mem_read(RING_ADDR + 28, 4))[0]


class TcpConn:
    def __init__(self, m: Model680, sport: int, dport: int, iss: int):
        self.m = m
        self.sport = sport
        self.dport = dport
        self.seq = iss
        self.ack = 0
        self.rx_buf = bytearray()

    def _collect(self):
        keep = []
        for item in self.m.tx_frames:
            if item[0] == "tcp" and item[1] == self.dport and item[2] == self.sport:
                _, _, _, dseq, dack, fl, pay = item
                if fl & 0x02:
                    self.ack = (dseq + 1) & 0xffffffff
                if pay:
                    if dseq == self.ack:
                        self.rx_buf.extend(pay)
                        self.ack = (self.ack + len(pay)) & 0xffffffff
                if fl & 0x01 and not pay:
                    self.ack = (dseq + 1) & 0xffffffff
            else:
                keep.append(item)
        self.m.tx_frames = keep

    def connect(self):
        self.m.feed_ncm(ncm_block(make_tcp_eth(self.sport, self.dport, self.seq, 0, 0x02)))
        self.seq = (self.seq + 1) & 0xffffffff
        self._collect()
        assert self.ack != 0, f"no SYN-ACK on port {self.dport}"
        self.m.feed_ncm(ncm_block(make_tcp_eth(self.sport, self.dport, self.seq, self.ack, 0x10)))
        self._collect()

    def send(self, data: bytes, mtu=1300):
        pos = 0
        while pos < len(data):
            chunk = data[pos:pos + mtu]
            self.m.feed_ncm(ncm_block(make_tcp_eth(self.sport, self.dport, self.seq, self.ack, 0x18, chunk)))
            self.seq = (self.seq + len(chunk)) & 0xffffffff
            self._collect()
            pos += len(chunk)
        if self.rx_buf:
            self.m.feed_ncm(ncm_block(make_tcp_eth(self.sport, self.dport, self.seq, self.ack, 0x10)))
            self._collect()

    def pump_until(self, pred, max_steps=160, dt=10):
        for _ in range(max_steps):
            self._collect()
            if pred(self.rx_buf):
                self.m.feed_ncm(ncm_block(make_tcp_eth(self.sport, self.dport, self.seq, self.ack, 0x10)))
                self._collect()
                return True
            assert self.m.step(dt) == 0
        self._collect()
        return bool(pred(self.rx_buf))

    def drain_rx(self):
        self._collect()
        out = bytes(self.rx_buf)
        self.rx_buf.clear()
        return out


def hap_seal(key: bytes, ctr: int, plain: bytes, chunk_sz=1024):
    aead = ChaCha20Poly1305(key)
    out = bytearray()
    off = 0
    while off < len(plain):
        chunk = plain[off:off + chunk_sz]
        aad = struct.pack("<H", len(chunk))
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        out.extend(aad)
        out.extend(aead.encrypt(nonce, chunk, aad))
        ctr += 1
        off += len(chunk)
    return bytes(out), ctr


def hap_open_all(key: bytes, ctr: int, wire: bytes):
    aead = ChaCha20Poly1305(key)
    out = bytearray()
    pos = 0
    while pos < len(wire):
        blen = struct.unpack_from("<H", wire, pos)[0]
        aad = wire[pos:pos + 2]
        ct = wire[pos + 2:pos + 2 + blen + 16]
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        out.extend(aead.decrypt(nonce, ct, aad))
        ctr += 1
        pos += 2 + blen + 16
    return bytes(out), ctr


def _run_oem_h264_header(annexb_bytes):
    pe = pefile.PE(str(OEM_DIR / "h264decdll.dll"))
    base = pe.OPTIONAL_HEADER.ImageBase
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(base, align(pe.OPTIONAL_HEADER.SizeOfImage, 0x1000))
    uc.mem_write(base, pe.get_memory_mapped_image())
    uc.mem_map(0x300000, 0x2000)
    uc.mem_map(0x400000, 0x10000)
    uc.mem_map(0x1000000, 0x400000)
    uc.reg_write(UC_ARM_REG_SP, 0x40F000)
    calls = {}
    def add_stub(n):
        a = 0x300000 + 4 * len(calls)
        calls[a] = n
        uc.mem_write(a, struct.pack("<I", 0xE12FFF1E))
        return a
    exps = {e.name.decode(): base + e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for ent in pe.DIRECTORY_ENTRY_IMPORT:
        dn = ent.dll.decode().lower()
        for imp in ent.imports:
            sname = imp.name.decode() if imp.name else f"ord#{imp.ordinal}"
            uc.mem_write(imp.address, struct.pack("<I", add_stub(f"{dn}!{sname}")))
    st = {"hp": 0x1000000, "cmd": 0x1380000}
    uc.mem_write(0x13C0000, b"\0" * 0x100)
    def hook(u, addr, sz, d):
        n = calls.get(addr)
        if not n:
            return
        r0, r1, r2, _ = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        sp = u.reg_read(UC_ARM_REG_SP)
        ret = 0
        if n == "coredll.dll!ord#1041":
            ret = st["hp"]; st["hp"] += align(max(1, r0), 16)
        elif n == "coredll.dll!ord#1018":
            ret = 0
        elif n == "coredll.dll!ord#1044":
            if r2:
                u.mem_write(r0, bytes(u.mem_read(r1, r2)))
            ret = r0
        elif n == "coredll.dll!ord#1047":
            if r2:
                u.mem_write(r0, bytes([r1 & 255]) * r2)
            ret = r0
        elif n == "pvr_mved1.dll!PVRInitialise":
            u.mem_write(r0, struct.pack("<I", 0x13C0000))
        elif n == "pvr_mved1.dll!PVREnableSurfMgr":
            u.mem_write(0x13C0040, struct.pack("<I", 1))
        elif n == "pvr_mved1.dll!PVRVDAGetCmdBuffer":
            arg4 = struct.unpack("<I", u.mem_read(sp, 4))[0]
            u.mem_write(arg4, struct.pack("<I", st["cmd"]))
        u.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
    uc.hook_add(UC_HOOK_CODE, hook, begin=0x300000, end=0x300FFF)
    ctx = call_arm(uc, exps["h264_dec_open"], 0, 0, 1)
    uc.mem_write(0x1200000, annexb_bytes)
    uc.mem_write(0x400200, struct.pack("<6I", 0, 0, 0, 0x1200000, len(annexb_bytes), 0))
    rc = struct.unpack("<i", struct.pack("<I", call_arm(uc, exps["h264_dec_header"], ctx, 0x400200)))[0]
    _, w, h, _, _, _ = struct.unpack("<6I", uc.mem_read(0x400200, 24))
    call_arm(uc, exps["h264_dec_close"], ctx)
    return rc, w, h


class TestSD680(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vid_elf = _build_vid_harness()
        cls.net_dll = _build_net680_dll()
        cls.high_aus, cls.high_refs, cls.high_raw = _make_high_l31_sample(800, 480, 4)

    def test_01_vid680_zerocopy_drain_and_large_idr(self):
        h = VidArmRunner(self.vid_elf)
        self.assertEqual(h.call(0, 0), 1)

        # Baseline Profile (0x42) + CAVLC PPS (0xCE) -> routes to MVED1 HW Mode-1
        sps = bytes([0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x03, 0x20])
        pps = bytes([0x68, 0xCE, 0x07, 0xF2])
        p_sps = h.write(0, sps)
        p_pps = h.write(64, pps)
        self.assertEqual(h.call(1, p_sps, len(sps) | (len(pps) << 16), p_pps), 1)

        # 180 KB IDR with inline SPS (NAL type 7) -> no duplicate SPS/PPS, dropBig == 0
        idr_body = b"\x65" + b"\x11" * (180 * 1024 - 32)
        avcc_inline = (
            struct.pack(">I", len(sps)) + sps
            + struct.pack(">I", len(pps)) + pps
            + struct.pack(">I", len(idr_body)) + idr_body
        )
        p_in = h.write(1024, avcc_inline)
        out_len = h.call(2, p_in, len(avcc_inline), 4 | (1 << 8))
        expected_len = 4 + len(sps) + 4 + len(pps) + 4 + len(idr_body)
        self.assertEqual(out_len, expected_len)
        self.assertEqual(h.call(5, 32), 0)
        h.call(7, 0, 32, VidArmRunner.SCRATCH + 0x200000)
        head = h.read(0x200000, 32)
        expect_head = b"\x00\x00\x00\x01" + sps + b"\x00\x00\x00\x01" + pps + b"\x00\x00\x00\x01\x65"
        self.assertTrue(head.startswith(expect_head), head.hex())

        h.call(3)
        self.assertEqual(h.call(5, 8), 854)
        self.assertEqual(h.call(5, 9), 480)
        self.assertEqual(h.call(5, 19), 864)
        self.assertEqual(h.call(5, 20), 432)
        self.assertEqual(h.call(5, 21), 0x3F800000)
        self.assertEqual(h.call(5, 22), 0x3F800000)
        self.assertEqual(h.call(5, 23), expected_len)
        self.assertEqual(h.call(5, 24), expected_len - 64)
        self.assertEqual(h.call(5, 16), 1)
        self.assertEqual(h.call(5, 11), 0)
        self.assertEqual(h.call(5, 10), 3)
        self.assertEqual(h.call(5, 12), 3)
        self.assertEqual(h.call(5, 29), 1)
        self.assertEqual(h.call(5, 0) & (1 << 8), 0)  # HW mode, NOT SW mode

        sps2 = bytes([0x67, 0x42, 0xC0, 0x1F, 0xAA, 0xBB, 0xCC])
        p_sps2 = h.write(0, sps2)
        self.assertEqual(h.call(1, p_sps2, len(sps2) | (len(pps) << 16), p_pps), 2)
        idr2 = b"\x65\x88\x84\x21\x55\x66"
        avcc2 = struct.pack(">I", len(idr2)) + idr2
        p_in2 = h.write(1024, avcc2)
        self.assertGreater(h.call(2, p_in2, len(avcc2), 4 | (1 << 8)), 0)
        h.call(3)
        self.assertEqual(h.call(5, 25), 2)
        self.assertTrue(h.call(5, 0) & (1 << 7))
        self.assertEqual(h.call(5, 11), 0)

        h.call(9)  # Exercise vid680_report()
        h.call(4)
        self.assertEqual(h.call(5, 29), 0)
        self.assertEqual(h.call(5, 30), 0)
        n = h.call(5, 18)
        log = [h.call(6, i) for i in range(n)]
        self.assertEqual(log[-7:], [20, 22, 23, 33, 32, 24, 31], log)
        self.assertEqual(log[:11], [1, 10, 2, 3, 11, 12, 13, 14, 15, 16, 17], log)

    def test_02_vid680_mode2_i420_copy_fallback(self):
        h = VidArmRunner(self.vid_elf)
        self.assertEqual(h.call(0, 1), 1)
        sps = bytes([0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x03, 0x20])
        pps = bytes([0x68, 0xCE, 0x07, 0xF2])
        p_sps = h.write(0, sps)
        p_pps = h.write(64, pps)
        h.call(1, p_sps, len(sps) | (len(pps) << 16), p_pps)
        idr = b"\x65\x88\x84\x21\x11\x22"
        avcc = struct.pack(">I", len(idr)) + idr
        p_in = h.write(256, avcc)
        self.assertGreater(h.call(2, p_in, len(avcc), 4 | (1 << 8)), 0)
        h.call(3)

        self.assertEqual(h.call(5, 26), 2)
        self.assertEqual(h.call(5, 27, 0), 1)
        self.assertEqual(h.call(5, 27, 1), 0)
        self.assertEqual(h.call(5, 14), 1)
        self.assertEqual(h.call(5, 12), 1)
        self.assertEqual(h.call(5, 13), 0)
        self.assertEqual(h.call(5, 29), 1)
        flags = h.call(5, 0)
        self.assertEqual(flags & ((1 << 3) | (1 << 5) | (1 << 6) | (1 << 8)), (1 << 3) | (1 << 5) | (1 << 6))
        self.assertEqual(h.call(8), 0)

        h.call(4)
        self.assertEqual(h.call(5, 28), 1)
        n = h.call(5, 18)
        log = [h.call(6, i) for i in range(n)]
        self.assertEqual(log[-8:], [20, 45, 22, 23, 33, 32, 24, 31], log)

    def test_03_vid680_bsm_out_fail_and_null_surf_fallback(self):
        h = VidArmRunner(self.vid_elf)
        self.assertEqual(h.call(0, 2), 1)
        sps = bytes([0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x03, 0x20])
        pps = bytes([0x68, 0xCE, 0x07, 0xF2])
        p_sps = h.write(0, sps)
        p_pps = h.write(64, pps)
        h.call(1, p_sps, len(sps) | (len(pps) << 16), p_pps)
        idr = b"\x65\x88\x84\x21"
        avcc = struct.pack(">I", len(idr)) + idr
        p_in = h.write(256, avcc)
        pf = b"\x41\x9A\x22\x33"
        avcc_p = struct.pack(">I", len(pf)) + pf
        p_pf = h.write(512, avcc_p)
        self.assertGreater(h.call(2, p_in, len(avcc), 4 | (1 << 8)), 0)
        self.assertGreater(h.call(2, p_pf, len(avcc_p), 4), 0)
        h.call(3)

        self.assertEqual(h.call(5, 15), 1)
        self.assertEqual(h.call(5, 13), 1)
        self.assertEqual(h.call(5, 14), 2)
        self.assertEqual(h.call(5, 12), 2)
        self.assertEqual(h.call(5, 34), 2)
        h.call(4)

    def test_04_ncm_stream_reassembly(self):
        m = Model680(self.net_dll)
        syn1 = make_tcp_eth(49152, 7000, 1000, 0, 0x02)
        b512 = ncm_exact_512_block(syn1)
        m.feed_ncm(b512[:200])
        self.assertEqual(m.n680()["SplitWaits"], 1)
        self.assertEqual(m.n680()["ReasmBlocks"], 0)
        m.feed_ncm(b512[200:])
        self.assertEqual(m.n680()["ReasmBlocks"], 1)
        self.assertEqual(m.n680()["Resyncs"], 0)

        syn2 = make_tcp_eth(49153, 7000, 2000, 0, 0x02)
        b2 = ncm_block(syn2)
        m.feed_ncm(b"\x00" + b2[:2])
        self.assertGreaterEqual(m.stat(10), 1)  # rxPad == stats633(10)
        m.feed_ncm(b2[2:])
        self.assertEqual(m.n680()["ReasmBlocks"], 2)
        self.assertEqual(m.n680()["Resyncs"], 0)

        eth_801 = make_tcp_eth(49154, 7000, 3000, 0, 0x02, b"X" * 727)
        self.assertEqual(len(eth_801), 801)
        b831 = bytearray(831)
        struct.pack_into("<4sHHHH4sHH", b831, 0, b"NCMH", 12, 1, 831, 12, b"NCM0", 16, 0)
        struct.pack_into("<HH", b831, 20, 30, 801)
        b831[30:] = eth_801
        m.feed_ncm(bytes(b831[:512]))
        m.feed_ncm(bytes(b831[512:]))
        self.assertEqual(m.n680()["ReasmBlocks"], 3)
        self.assertEqual(m.n680()["Resyncs"], 0)

        garbage = b"\xDE\xAD\xBE\xEF" * 6
        b_ok = ncm_block(make_tcp_eth(49155, 7000, 4000, 0, 0x02))
        m.feed_ncm(garbage + b_ok)
        self.assertGreater(m.n680()["Resyncs"], 0)
        self.assertEqual(m.n680()["ReasmBlocks"], 4)

        b_ncm1 = make_ncm1_early(make_tcp_eth(49156, 7000, 5000, 0, 0x02))
        m.feed_ncm(b_ncm1)
        self.assertGreater(m.n680()["NdpEarly"], 0)
        self.assertEqual(m.n680()["ReasmBlocks"], 5)

    def _get_m2_salt_B(self, seed):
        m = Model680(self.net_dll, seed=seed)
        c = TcpConn(m, 49152, 7000, 10000)
        c.connect()
        m1 = t49.rtsp_req("POST", "/pair-setup", 0, t49.tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")]))
        c.send(m1)
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b and len(b) > 400))
        _, body2 = t49.parse_rtsp_resp(c.drain_rx())
        t2 = t49.tlv_unpack(body2)
        return m, t2[0x02], t2[0x03]

    def test_05_srp_seed_leading_zero_and_m4_m5_recovery_to_video(self):
        m_a, salt_a, B_a = self._get_m2_salt_B(11111)
        m_b, salt_b, B_b = self._get_m2_salt_B(22222)
        self.assertTrue(m_a.n680()["Flags"] & (1 << 1))
        self.assertTrue(m_b.n680()["Flags"] & (1 << 1))
        self.assertNotEqual(salt_a, salt_b)
        self.assertNotEqual(B_a, B_b)
        self.assertEqual(len(B_a), 384)
        self.assertNotEqual(B_a[0], 0)
        self.assertEqual(len(B_b), 384)
        self.assertNotEqual(B_b[0], 0)

        self.assertEqual(m_a.call("port680_should_recover", m_a.now), 0)
        for _ in range(125):
            m_a.step(100)
        self.assertEqual(m_a.call("port680_should_recover", m_a.now), 2)

        N, N_bytes = t49.rfc5054_3072_N()
        g = 5
        mfi_priv = ec.generate_private_key(ec.SECP256R1())
        mfi_pub = mfi_priv.public_key()
        mfi_priv_bytes = mfi_priv.private_numbers().private_value.to_bytes(32, "big")
        mfi_cert = bytes((i * 41 + 7) & 0xff for i in range(609))

        m = Model680(self.net_dll, seed=33333, attach_ring=True, mfi=(mfi_cert, mfi_priv_bytes))

        # Conn #1 (49152): replay QM86/QM88 M4->M5 stall
        c1 = TcpConn(m, 49152, 7000, 1000)
        c1.connect()
        c1.send(t49.rtsp_req("POST", "/pair-setup", 0, t49.tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])))
        self.assertTrue(c1.pump_until(lambda b: b"\r\n\r\n" in b and len(b) > 400))
        _, body2_c1 = t49.parse_rtsp_resp(c1.drain_rx())
        salt_c1 = t49.tlv_unpack(body2_c1)[0x02]
        m.feed_ncm(ncm_block(make_tcp_eth(49152, 7000, c1.seq, c1.ack, 0x11)))
        c1.seq = (c1.seq + 1) & 0xffffffff
        m.feed_ncm(ncm_block(make_tcp_eth(49152, 7000, c1.seq, c1.ack, 0x14)))
        for _ in range(25):
            m.step(100)
        self.assertEqual(m.call("port680_should_recover", m.now), 1)
        err_before_reset = m.stat(3)  # Conn #1 peer RST|ACK increments failed (lost()) to 1
        m.call("port680_reset_ctrl")
        m.call("port680_note_recover_start")
        self.assertEqual(m.n680()["CtrlResets"], 1)
        self.assertEqual(m.n680()["RecoverStarts"], 1)
        self.assertTrue(m.n680()["Flags"] & (1 << 5))
        self.assertEqual(m.stat(3), err_before_reset)  # recovery itself adds 0 errors

        # Conn #2 (49153): fresh SRP salt (reseed worked!) + leading-zero A stripped M2
        c = TcpConn(m, 49153, 7000, 50000)
        c.connect()
        c.send(t49.rtsp_req("POST", "/pair-setup", 0, t49.tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])))
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b and len(b) > 400))
        _, body2 = t49.parse_rtsp_resp(c.drain_rx())
        t2 = t49.tlv_unpack(body2)
        salt, B_min = t2[0x02], t2[0x03]
        self.assertNotEqual(salt, salt_c1)  # pair680_reseed_srp refreshed salt on recovery!
        B_int = int.from_bytes(B_min, "big")
        B_pad = B_min
        a_int = A_pad = None
        for seed_i in range(5000):
            cand = int.from_bytes(hashlib.sha256(f"lead0-680-{seed_i}".encode()).digest(), "big")
            A_cand = pow(g, cand, N).to_bytes(384, "big")
            if A_cand[0] == 0x00:
                a_int, A_pad = cand, A_cand
                break
        self.assertIsNotNone(a_int)
        A_min = A_pad.lstrip(b"\x00")
        self.assertLess(len(A_min), 384)
        k_int = int.from_bytes(hashlib.sha512(N_bytes + b"\x00" * 383 + b"\x05").digest(), "big") % N
        x_int = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
        u_int = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
        S_int = pow((B_int - k_int * pow(g, x_int, N)) % N, a_int + u_int * x_int, N)
        K = hashlib.sha512(S_int.to_bytes(384, "big").lstrip(b"\x00")).digest()
        hNx = bytes(x ^ y for x, y in zip(hashlib.sha512(N_bytes).digest(), hashlib.sha512(b"\x05").digest()))
        M1 = hashlib.sha512(hNx + hashlib.sha512(b"Pair-Setup").digest() + salt + A_min + B_min + K).digest()
        M2_expected_stripped = hashlib.sha512(A_min + M1 + K).digest()
        c.send(t49.rtsp_req("POST", "/pair-setup", 1, t49.tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1)])))
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b and len(b) >= 120, max_steps=300, dt=5))
        _, body4 = t49.parse_rtsp_resp(c.drain_rx())
        t4 = t49.tlv_unpack(body4)
        self.assertEqual(t4[0x06], b"\x04")
        self.assertEqual(t4[0x04], M2_expected_stripped)

        enc_key = t49.hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        sub5 = t49.tlv_pack([(0x01, b"IPHONE-ID"), (0x03, bytes(range(32))), (0x0a, bytes(range(64)))])
        enc5 = t49.aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5)
        c.send(t49.rtsp_req("POST", "/pair-setup", 2, t49.tlv_pack([(0x06, b"\x05"), (0x05, enc5)])))
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b and len(b) > 100))
        _, body6 = t49.parse_rtsp_resp(c.drain_rx())
        sub6 = t49.tlv_unpack(t49.aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t49.tlv_unpack(body6)[0x05]))
        acc_ed_pub = sub6[0x03]

        cli_x_sk = x25519.X25519PrivateKey.generate()
        cli_x_pk = cli_x_sk.public_key().public_bytes_raw()
        c.send(t49.rtsp_req("POST", "/pair-verify", 3, t49.tlv_pack([(0x06, b"\x01"), (0x03, cli_x_pk)])))
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b and len(b) > 100))
        _, body_pv2 = t49.parse_rtsp_resp(c.drain_rx())
        t_pv2 = t49.tlv_unpack(body_pv2)
        acc_x_pk = t_pv2[0x03]
        pv_shared = cli_x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(acc_x_pk))
        pv_enc_key = t49.hkdf_sha512_32(pv_shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        sub_pv2 = t49.tlv_unpack(t49.aead_dec(pv_enc_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
        t49.ed_verify(acc_ed_pub, acc_x_pk + sub_pv2[0x01] + cli_x_pk, sub_pv2[0x0a])
        sub_pv3 = t49.tlv_pack([(0x01, b"IPHONE-ID"), (0x0a, bytes(range(64)))])
        enc_pv3 = t49.aead_enc(pv_enc_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3)
        c.send(t49.rtsp_req("POST", "/pair-verify", 4, t49.tlv_pack([(0x06, b"\x03"), (0x05, enc_pv3)])))
        self.assertTrue(c.pump_until(lambda b: b"\r\n\r\n" in b))
        _, body_pv4 = t49.parse_rtsp_resp(c.drain_rx())
        self.assertEqual(t49.tlv_unpack(body_pv4)[0x06], b"\x04")

        c2a = hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Write-Encryption-Key")
        a2c = hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Read-Encryption-Key")
        ev_read_phone = hkdf_sha512_32(pv_shared, b"Events-Salt", b"Events-Write-Encryption-Key")
        ev_write_phone = hkdf_sha512_32(pv_shared, b"Events-Salt", b"Events-Read-Encryption-Key")
        c2a_ctr = a2c_ctr = ev_p2a_ctr = ev_a2p_ctr = 0

        def ctrl_rpc(plain_req):
            nonlocal c2a_ctr, a2c_ctr
            wire, c2a_ctr = hap_seal(c2a, c2a_ctr, plain_req)
            c.send(wire)
            self.assertTrue(c.pump_until(lambda b: len(b) >= 2 and len(b) >= 2 + struct.unpack_from("<H", b, 0)[0] + 16))
            raw_r = c.drain_rx()
            while True:
                pos = 0
                ok = True
                while pos < len(raw_r):
                    if len(raw_r) - pos < 2:
                        ok = False; break
                    bl = struct.unpack_from("<H", raw_r, pos)[0]
                    if len(raw_r) - pos < 2 + bl + 16:
                        ok = False; break
                    pos += 2 + bl + 16
                if ok:
                    break
                self.assertTrue(c.pump_until(lambda b: len(b) > 0, max_steps=40, dt=5))
                raw_r += c.drain_rx()
            plain_r, a2c_ctr = hap_open_all(a2c, a2c_ctr, raw_r)
            return t49.parse_rtsp_resp(plain_r)

        sap_peer_sk = x25519.X25519PrivateKey.generate()
        sap_peer_pk = sap_peer_sk.public_key().public_bytes_raw()
        hdr_sap, body_sap = ctrl_rpc(
            b"POST /auth-setup RTSP/1.0\r\nCSeq: 5\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: 33\r\n\r\n\x01" + sap_peer_pk
        )
        self.assertIn("200 OK", hdr_sap)
        acc_sap_pk = body_sap[:32]
        clen = struct.unpack_from(">I", body_sap, 32)[0]
        self.assertEqual(body_sap[36:36 + clen], mfi_cert)
        enc_sig = body_sap[40 + clen:40 + clen + 64]
        sap_shared = sap_peer_sk.exchange(x25519.X25519PublicKey.from_public_bytes(acc_sap_pk))
        dec = Cipher(
            algorithms.AES(hashlib.sha1(b"AES-KEY" + sap_shared).digest()[:16]),
            modes.CTR(hashlib.sha1(b"AES-IV" + sap_shared).digest()[:16]),
        ).decryptor()
        raw_sig = dec.update(enc_sig) + dec.finalize()
        der_sig = encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big"))
        mfi_pub.verify(der_sig, hashlib.sha256(acc_sap_pk + sap_peer_pk).digest(), ec.ECDSA(Prehashed(hashes.SHA256())))

        hdr_info, body_info = ctrl_rpc(b"GET /info RTSP/1.0\r\nCSeq: 6\r\nContent-Length: 0\r\n\r\n")
        self.assertIn("200 OK", hdr_info)
        info = plistlib.loads(body_info)
        self.assertEqual(info["displays"][0]["widthPixels"], 800)

        s1_body = plistlib.dumps({"timingPort": 54321, "timingProtocol": "NTP"}, fmt=plistlib.FMT_BINARY)
        hdr_s1, _ = ctrl_rpc(
            f"SETUP rtsp://fe80::2/1 RTSP/1.0\r\nCSeq: 7\r\nContent-Type: application/x-apple-binary-plist\r\n"
            f"Content-Length: {len(s1_body)}\r\n\r\n".encode("ascii") + s1_body
        )
        self.assertIn("200 OK", hdr_s1)
        self.assertEqual(m.n680()["PeerTimingPort"], 54321)
        for _ in range(110):
            m.step(10)
        ntp_pkts = [f for f in m.tx_frames if f[0] == "udp" and f[2] == 54321 and len(f[6]) == 32 and f[6][1] == 0xD2]
        self.assertGreaterEqual(len(ntp_pkts), 1)
        self.assertGreaterEqual(m.n680()["NtpReqTx"], 1)

        hdr_rec, _ = ctrl_rpc(b"RECORD rtsp://fe80::2/1 RTSP/1.0\r\nCSeq: 8\r\nContent-Length: 0\r\n\r\n")
        self.assertIn("200 OK", hdr_rec)

        cid = 0x1122334455667788
        s2_body = plistlib.dumps({"streams": [{"type": 110, "streamConnectionID": cid}]}, fmt=plistlib.FMT_BINARY)
        hdr_s2, _ = ctrl_rpc(
            f"SETUP rtsp://fe80::2/1 RTSP/1.0\r\nCSeq: 9\r\nContent-Type: application/x-apple-binary-plist\r\n"
            f"Content-Length: {len(s2_body)}\r\n\r\n".encode("ascii") + s2_body
        )
        self.assertIn("200 OK", hdr_s2)

        ev = TcpConn(m, 49200, 7001, 60000)
        ev.connect()
        ev_req = b"POST /command RTSP/1.0\r\nCSeq: 7\r\nContent-Length: 0\r\n\r\n"
        ev_wire, ev_p2a_ctr = hap_seal(ev_write_phone, ev_p2a_ctr, ev_req)
        ev.send(ev_wire)
        self.assertTrue(ev.pump_until(lambda b: len(b) >= 18))
        ev_plain, ev_a2p_ctr = hap_open_all(ev_read_phone, ev_a2p_ctr, ev.drain_rx())
        self.assertIn(b"RTSP/1.0 200 OK", ev_plain)
        self.assertIn(b"CSeq: 7", ev_plain)
        self.assertGreaterEqual(m.n680()["EvRxReply"], 1)

        sc = TcpConn(m, 49201, 7003, 70000)
        sc.connect()
        self.assertTrue(ev.pump_until(lambda b: len(b) >= 18, max_steps=180, dt=10))
        fkf_plain, ev_a2p_ctr = hap_open_all(ev_read_phone, ev_a2p_ctr, ev.drain_rx())
        self.assertIn(b"POST /command RTSP/1.0", fkf_plain)
        fkf_body = fkf_plain.split(b"\r\n\r\n", 1)[1]
        self.assertEqual(plistlib.loads(fkf_body), {"type": "forceKeyFrame"})
        self.assertTrue(m.n680()["Flags"] & (1 << 4))

        scr_key = hkdf_sha512_32(pv_shared, f"DataStream-Salt{cid}".encode(), b"DataStream-Output-Encryption-Key")
        scr_aead = ChaCha20Poly1305(scr_key)
        sps20 = bytes([0x67, 0x64, 0x00, 0x1F]) + bytes(range(16))
        pps4 = b"\x68\xEE\x3C\x80"
        stream = bytearray(make_wire_msg(1, make_avcc(profile=100, level=31, nal_len_size=4, sps=sps20, pps=pps4)))
        idr_nal = b"\x65" + b"\x11" * 1200
        frames = [make_nal_frame([idr_nal])] + [make_nal_frame([b"\x41" + bytes([0x20 + i]) * 300]) for i in range(5)]
        for idx, plain in enumerate(frames):
            hdr = bytearray(128)
            struct.pack_into("<I", hdr, 0, len(plain) + 16)
            hdr[4] = 0
            nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", idx)
            ct = scr_aead.encrypt(nonce, plain, bytes(hdr))
            stream += bytes(hdr) + ct
        sc.send(bytes(stream))
        for _ in range(10):
            m.step(5)

        d = m.d676()
        self.assertEqual((d["DecOk"], d["DecFail"], d["IdrFrames"], d["NonIdrFrames"]), (6, 0, 1, 5), d)
        self.assertEqual(m.ring_pushed(), 6)
        slen0, sflags0, sdata0 = m.read_ring_slot(0)
        expect_prefix = b"\x00\x00\x00\x01" + sps20 + b"\x00\x00\x00\x01" + pps4 + b"\x00\x00\x00\x01" + idr_nal
        self.assertEqual(sflags0, 1)
        self.assertEqual(slen0, len(expect_prefix))
        self.assertEqual(sdata0, expect_prefix)

    def test_06_report680_parser_invariants_and_qm_regression(self):
        expected_prefixes = {
            "QM81.TXT": "SD675_TIMELINE_METADATA",
            "QM82.TXT": "SD676_SCREEN_DECRYPT",
            "QM83.TXT": "SD677_SCREEN_DECRYPT_90S",
            "QM84.TXT": "SD678_CMD_VIEWAREA_90S",
            "QM85.TXT": "SD678_CMD_VIEWAREA_90S",
            "QM86.TXT": "SD678_CMD_VIEWAREA_90S",
            "QM87.TXT": "SD678_CMD_VIEWAREA_90S",
            "QM88.TXT": "SD679_H264_OVERLAY_90S",
        }
        for name, exp in expected_prefixes.items():
            raw = (ROOT / "reports/A4L" / name).read_bytes().decode("utf-16")
            out = pair_check._assess(raw, details673=True)
            self.assertTrue(out.startswith(exp), f"{name}: got {out.splitlines()[0]}, expected {exp}")

        qm87_raw = (ROOT / "reports/A4L/QM87.TXT").read_bytes().decode("utf-16")
        lines = qm87_raw.splitlines()
        lines[0] = report676.HEADER680
        lines = [l.replace("lwN658WindowMs=90000", "lwN658WindowMs=120000") for l in lines]
        idx = next(i for i, l in enumerate(lines) if l.startswith("lwC678Flags="))
        n_row = (
            "lwN680Flags=63 lwN680ReasmBlocks=48 lwN680SplitWaits=5 lwN680Resyncs=0 "
            "lwN680NdpEarly=1 lwN680CtrlResets=1 lwN680RecoverStarts=1 lwN680PeerTimingPort=54321 "
            "lwN680NtpReqTx=4 lwN680EvRxReply=2"
        )
        v_row1 = (
            "lwV680Flags=511 lwV680RingOk=1 lwV680Pushed=6 lwV680DropFull=0 lwV680DropBig=0 "
            "lwV680BadNal=0 lwV680HwInit=1 lwV680InitErr=0 lwV680HdrOk=1 lwV680HdrErr=0"
        )
        v_row2 = (
            "lwV680Width=800 lwV680Height=480 lwV680DecOk=6 lwV680DecErr=0 lwV680RenOk=6 "
            "lwV680RenErr=0 lwV680FbRenOk=6 lwV680NullSurf=0 lwV680DrainCnt=0 lwV680WaitIdr=0 "
            "lwV680LastProcErr=0 lwV680MaxDecMs=38 lwV680MaxRenMs=4"
        )
        good_lines = lines[:idx + 1] + [n_row, v_row1, v_row2] + lines[idx + 1:]
        good_text = "\r\n".join(good_lines) + "\r\n"
        self.assertLess(len(good_text), 40959, f"report length {len(good_text)} exceeds WCHAR cap")

        out = report676.summary(good_lines, pair_check.LAB_FIELDS, details=True)
        self.assertTrue(out.startswith("SD680_HWVID_RECOVER_120S"), out)
        self.assertIn("net680 flags=63", out)
        self.assertIn("vid680 ringOk=1 pushed=6", out)

        # Clean (no recovery) 6.80 report
        clean_lines = list(good_lines)
        clean_lines[idx + 1] = n_row.replace("lwN680CtrlResets=1 lwN680RecoverStarts=1", "lwN680CtrlResets=0 lwN680RecoverStarts=0")
        self.assertTrue(report676.summary(clean_lines, pair_check.LAB_FIELDS, details=True).startswith("SD680_HWVID_RECOVER_120S"))

        # Recovered 6.80 report with an extra recovery S66 (reason=4 START666_AVAIL) + A68 row
        rec_lines = []
        t66_sends = 0
        last_s_at = 0
        inserted_s66 = False
        inserted_a68 = False
        for l in good_lines:
            if l.startswith("trace666Polls="):
                toks = l.split()
                sends_val = int(toks[1].split("=")[1])
                toks[1] = f"trace666Sends={sends_val + 1}"
                t66_sends = sends_val + 1
                rec_lines.append(" ".join(toks))
            elif l.startswith("trace668Starts="):
                if not inserted_s66:
                    rec_lines.append(f"S66 {last_s_at + 15000} 4 0")
                    inserted_s66 = True
                toks = l.split()
                st_val = int(toks[0].split("=")[1])
                toks[0] = f"trace668Starts={st_val + 1}"
                rec_lines.append(" ".join(toks))
            elif l.startswith("S66 "):
                last_s_at = int(l.split()[1])
                rec_lines.append(l)
            elif l.startswith("A68 "):
                rec_lines.append(l)
                if not inserted_a68:
                    toks = l.split()
                    toks[1] = f"at={last_s_at + 15000}"
                    toks[2] = "reason=4"
                    toks[3] = "rc=0"
                    rec_lines.append(" ".join(toks))
                    inserted_a68 = True
            else:
                l2 = l.replace("lwStartRetry=0", "lwStartRetry=1").replace("ncmStartCount=1", "ncmStartCount=2")
                rec_lines.append(l2)
        # Recovered 6.80 report mirroring real host637.h recovery output:
        # S66 <at> 4 0 + A68 reason=4 rc=0, trace666Sends+=1, trace668Starts+=1, lwStartRetry=1, ncmStartCount=2
        rec_out = report676.summary(rec_lines, pair_check.LAB_FIELDS, details=True)
        self.assertTrue(inserted_s66 and inserted_a68 and t66_sends >= 2)
        self.assertTrue(rec_out.startswith("SD680_HWVID_RECOVER_120S"), rec_out)

        bad_cases = [
            ("windowMs != 120000", [l.replace("lwN658WindowMs=120000", "lwN658WindowMs=90000") for l in good_lines]),
            ("fbRenOk > renOk", [l.replace("lwV680FbRenOk=6", "lwV680FbRenOk=7") for l in good_lines]),
            ("renOk > 0 && !hdrOk", [l.replace("lwV680HdrOk=1", "lwV680HdrOk=0") for l in good_lines]),
            ("pushed > nalOk", [l.replace("lwV680Pushed=6", "lwV680Pushed=7") for l in good_lines]),
            ("recoverStarts > 2", [l.replace("lwN680RecoverStarts=1", "lwN680RecoverStarts=3") for l in good_lines]),
            ("peerTimingPort > 65535", [l.replace("lwN680PeerTimingPort=54321", "lwN680PeerTimingPort=70000") for l in good_lines]),
        ]
        for label, bl in bad_cases:
            res = report676.summary(bl, pair_check.LAB_FIELDS, details=False)
            self.assertEqual(res, "SD680_INCONSISTENT", f"{label}: got {res}")

    def test_07_real_high_l31_edge264_pixel_exact_and_perf(self):
        h = VidArmRunner(self.vid_elf)
        self.assertEqual(h.call(0, 3), 1)  # scenario 3: SW edge264 + BHVidRenderer CVR overlay

        dst_addr = h.call(5, 42)
        insns = []
        w, ht = 800, 480
        y_sz = w * ht
        u_sz = (w // 2) * (ht // 2)
        for idx, (au, (ref_y, ref_u, ref_v)) in enumerate(zip(self.high_aus, self.high_refs)):
            avcc = _annexb_to_avcc(au)
            p_in = h.write(1024, avcc)
            is_idr = 1 if idx == 0 else 0
            self.assertEqual(h.call(2, p_in, len(avcc), 4 | (is_idr << 8)), len(avcc))
            _, n_insn = h.call(3, count_insns=True)
            insns.append(n_insn)

            self.assertEqual(h.call(5, 10), idx + 1, f"decOk mismatch at frame {idx}")
            self.assertEqual(h.call(5, 11), 0, f"decErr nonzero at frame {idx}")
            self.assertEqual(h.call(5, 12), idx + 1, f"renOk mismatch at frame {idx}")
            self.assertEqual(h.call(5, 14), idx + 1, f"fbRenOk mismatch at frame {idx}")

            # Read Y, U, V directly from CVR overlay destination surface and compare 100% bit-exact!
            fb = bytes(h.mu.mem_read(dst_addr, y_sz + u_sz * 2))
            got_y = np.frombuffer(fb[:y_sz], np.uint8).reshape(ht, w)
            got_u = np.frombuffer(fb[y_sz:y_sz + u_sz], np.uint8).reshape(ht // 2, w // 2)
            got_v = np.frombuffer(fb[y_sz + u_sz:], np.uint8).reshape(ht // 2, w // 2)
            self.assertEqual(int(np.max(np.abs(got_y.astype(np.int16) - ref_y.astype(np.int16)))), 0, f"Y diff at frame {idx}")
            self.assertEqual(int(np.max(np.abs(got_u.astype(np.int16) - ref_u.astype(np.int16)))), 0, f"U diff at frame {idx}")
            self.assertEqual(int(np.max(np.abs(got_v.astype(np.int16) - ref_v.astype(np.int16)))), 0, f"V diff at frame {idx}")

        # Verify repeated identical SPS+PPS before a 2nd IDR decodes cleanly & bit-exact (real CarPlay behavior)
        avcc_idr2 = _annexb_to_avcc(self.high_aus[0])
        p_idr2 = h.write(1024, avcc_idr2)
        self.assertEqual(h.call(2, p_idr2, len(avcc_idr2), 4 | (1 << 8)), len(avcc_idr2))
        h.call(3)
        self.assertEqual(h.call(5, 10), len(self.high_aus) + 1, "decOk mismatch on 2nd IDR")
        self.assertEqual(h.call(5, 11), 0, "decErr nonzero on 2nd IDR")
        self.assertEqual(h.call(5, 12), len(self.high_aus) + 1, "renOk mismatch on 2nd IDR")
        fb2 = bytes(h.mu.mem_read(dst_addr, y_sz + u_sz * 2))
        ref_y0, ref_u0, ref_v0 = self.high_refs[0]
        self.assertEqual(int(np.max(np.abs(np.frombuffer(fb2[:y_sz], np.uint8).reshape(ht, w).astype(np.int16) - ref_y0.astype(np.int16)))), 0)
        self.assertEqual(int(np.max(np.abs(np.frombuffer(fb2[y_sz:y_sz + u_sz], np.uint8).reshape(ht // 2, w // 2).astype(np.int16) - ref_u0.astype(np.int16)))), 0)
        self.assertEqual(int(np.max(np.abs(np.frombuffer(fb2[y_sz + u_sz:], np.uint8).reshape(ht // 2, w // 2).astype(np.int16) - ref_v0.astype(np.int16)))), 0)

        # Must NEVER load BHSurfMgr.dll or h264decdll.dll for High@L3.1!
        self.assertEqual(h.call(5, 35), 1)   # BHVidRenderer.dll loaded once
        self.assertEqual(h.call(5, 36), 0)   # BHSurfMgr.dll NOT loaded
        self.assertEqual(h.call(5, 37), 0)   # h264decdll.dll NOT loaded
        flags = h.call(5, 0)
        want_flags = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 8)
        self.assertEqual(flags & want_flags, want_flags, hex(flags))
        self.assertEqual(h.call(5, 29), 1)   # vid680_active() == 1

        stack_used = h.max_stack_used()
        heap_peak = h.call(5, 39)
        self.assertLess(stack_used, 32768, f"peak stack {stack_used} B exceeds 32 KB safety budget")
        self.assertLess(heap_peak, 12 * 1024 * 1024, f"peak heap {heap_peak} B too large")

        # Teardown -> exact reverse order, zero leaks, full RAM wipe!
        h.call(4)
        self.assertEqual(h.call(5, 29), 0)
        self.assertEqual(h.call(5, 38), 0, f"heap leak: alloc={h.call(5,40)} free={h.call(5,41)}")
        self.assertEqual(h.call(5, 43), 0, "freed heap not wiped clean")
        self.assertEqual(h.call(5, 30), 0, "ring/frame buffers not wiped clean")
        n = h.call(5, 18)
        log = [h.call(6, i) for i in range(n)]
        self.assertEqual(log[:2], [1, 10], log)
        self.assertEqual(log[-4:], [20, 45, 24, 31], log)

        print(
            f"\n[edge264 High@L3.1 800x480 ARMv4T] "
            f"IDR_insns={insns[0]:,} (~{insns[0]/6e5:.0f}ms@600MHz) "
            f"P_insns={[f'{x:,}' for x in insns[1:]]} (avg ~{sum(insns[1:])/len(insns[1:])/6e5:.0f}ms@600MHz) "
            f"stack={stack_used}B/65536B heapPeak={heap_peak/1048576:.2f}MiB BIT-EXACT=0_DIFF"
        )

    def test_08_real_oem_h264decdll_baseline_vs_high_routing(self):
        # 1. Real H264FULL.264 (Baseline profile=66, CAVLC) -> succeeds on real OEM h264decdll.dll (rc=0, 800x480)
        rc_b, w_b, h_b = _run_oem_h264_header(STREAM_PATH.read_bytes())
        self.assertEqual((rc_b, w_b, h_b), (0, 800, 480))

        # 2. Real PyAV High@L3.1 (profile=100, CABAC) -> fails/misparses on real OEM h264decdll.dll!
        rc_h, w_h, h_h = _run_oem_h264_header(self.high_raw)
        self.assertTrue(rc_h != 0 or (w_h, h_h) != (800, 480), f"unexpected High@L3.1 OEM result: rc={rc_h} {w_h}x{h_h}")

        # 3. Same High@L3.1 stream routes to SW edge264 in vid680 (never touches h264decdll.dll) and decodes cleanly!
        h = VidArmRunner(self.vid_elf)
        self.assertEqual(h.call(0, 3), 1)
        avcc0 = _annexb_to_avcc(self.high_aus[0])
        p_in = h.write(1024, avcc0)
        self.assertEqual(h.call(2, p_in, len(avcc0), 4 | (1 << 8)), len(avcc0))
        h.call(3)
        self.assertTrue(h.call(5, 0) & (1 << 8))
        self.assertEqual(h.call(5, 37), 0)
        self.assertEqual((h.call(5, 8), h.call(5, 9), h.call(5, 10), h.call(5, 12)), (800, 480, 1, 1))
        h.call(4)
        print(f"\n[OEM h264decdll.dll] Baseline H264FULL.264 -> rc={rc_b} {w_b}x{h_b} | High@L3.1 -> rc={rc_h} {w_h}x{h_h} (misparsed; routed to edge264 SW!)")


if __name__ == "__main__":
    unittest.main()
