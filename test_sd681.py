"""Comprehensive offline ARMv4T Unicorn verification suite for CEProbe 6.81 SD.

Covers:
1. info669_bplist / touch681_body / touch681_plain wire schema on ARMv4T.
2. Verbatim probe/swap.c UI dispatch (6.80 mis-stop repro + 6.81 hit-test,
   boundaries, capture/cancel re-entrancy, two-step visible exit, age-cut).
3. Verbatim net633/touch681.h + touch681_net.h + cmd678.h + BearSSL AEAD
   slow-consumer queue, coalescing, full-slot release reserve, expiry,
   write error abort, reconnect/disconnect isolation, rx split counters.
4. Verbatim vid680.h (-DNEXT681) + edge264 single-slot poll, 0.9x dst rect,
   pixel-exact High@L3.1 YUV, cost/frame split, and RAM wipe.
5. Verbatim ARM report builder: lossless T681=/A681=/N681= round-trip,
   worst-case full-load capacity <= 40,959 UTF-16 code units, FORBIDDEN-safe
   base-64 alphabet, realistic plain & forced-compact pair_check parsing.
6. report681.py stage classifications, negative/mixed matrix, QH75/QM89 compat.
7. Staged binary ABI/import/marker verification when SD681_QA_STAGE is set.
"""
import hashlib
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import numpy as np
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import build
import build_sd680
import build_sd681
from test_sd680 import _annexb_to_avcc, _make_high_l31_sample

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import link668  # noqa: E402
import pair_check  # noqa: E402
import report676  # noqa: E402
import report681  # noqa: E402

try:
    from elftools.elf.elffile import ELFFile
except ImportError as exc:  # pragma: no cover
    raise RuntimeError("pyelftools required") from exc


def _load_c_byte_array(path, var_name):
    text = Path(path).read_text(encoding="utf-8")
    m = re.search(rf"{re.escape(var_name)}\[\d*\]\s*=\s*\{{([^}}]*)\}}", text, re.S)
    if not m:
        raise ValueError(f"Array {var_name} not found in {path}")
    return bytes(int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1)))


def _parse_hid_descriptor(desc):
    items = []
    i = 0
    while i < len(desc):
        b = desc[i]
        size = (0, 1, 2, 4)[b & 3]
        typ = (b >> 2) & 3
        tag = (b >> 4) & 15
        val = int.from_bytes(desc[i + 1:i + 1 + size], "little") if size else 0
        items.append((typ, tag, size, val))
        i += 1 + size
    return items


class ArmElf:
    """Generic flat-mapped ARMv4T ELF runner using Unicorn."""

    def __init__(self, elf_path, mem_size=0x03000000, stack_top=0x02F80000):
        elf_bytes = Path(elf_path).read_bytes()
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu.mem_map(0x00000000, mem_size)
        self.stack_top = stack_top
        self.stop_lr = mem_size - 0x1000
        self.symbols = {}
        with open(elf_path, "rb") as f:
            ef = ELFFile(f)
            for seg in ef.iter_segments():
                if seg["p_type"] == "PT_LOAD":
                    self.mu.mem_write(seg["p_vaddr"], seg.data())
            symtab = ef.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols():
                if sym.name:
                    self.symbols[sym.name] = sym["st_value"]
            self.entry = ef.header["e_entry"]
        _ = elf_bytes

    def call(self, fn_name, a0=0, a1=0, a2=0, a3=0):
        addr = self.symbols[fn_name]
        self.mu.reg_write(UC_ARM_REG_SP, self.stack_top)
        self.mu.reg_write(UC_ARM_REG_LR, self.stop_lr)
        self.mu.reg_write(UC_ARM_REG_R0, a0 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R1, a1 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R2, a2 & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_R3, a3 & 0xffffffff)
        self.mu.emu_start(addr, self.stop_lr)
        return self.mu.reg_read(UC_ARM_REG_R0)

    def read_u32(self, sym, offset=0):
        addr = self.symbols[sym] + offset
        return struct.unpack("<I", self.mu.mem_read(addr, 4))[0]

    def write_u32(self, sym, val, offset=0):
        self.mu.mem_write(self.symbols[sym] + offset, struct.pack("<I", val & 0xffffffff))

    def read_bytes(self, addr, length):
        return bytes(self.mu.mem_read(addr, length))

    def write_bytes(self, addr, data):
        self.mu.mem_write(addr, data)


def _ensure_edge264_objs(stage):
    return build_sd681.edge264_objects(stage)

LIBC_STUB_C = r'''
#include <stddef.h>
#include <stdint.h>
typedef unsigned int U;
typedef unsigned char B;
#include "probe/freestanding43.h"
'''

def _build_libc_stub():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="ut681_libc_"))
    c = td / "libc_stub.c"
    c.write_text(LIBC_STUB_C, encoding="ascii")
    o = td / "libc_stub.o"
    build.compile_arm(c, o, "-O2", "-fno-builtin", "-I", str(ROOT))
    return o


def _base_media_flags(is_681=True):
    import build_pair46
    flags = [
        "-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
        "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664",
        "-DSD665", "-DSD666", "-DSD667", "-DSD668", "-DSD669", "-DSD670",
        "-DSD671", "-DSD672", "-DSD673", "-DSD674", "-DSD675", "-DSD676",
        "-DSD677", "-DSD678", "-DSD679", "-DSD680",
        *build_pair46.flags637(), "-DNEXT640", *(f"-DNEXT{n}" for n in range(642, 681)),
    ]
    if is_681:
        flags.extend(["-DSD681", "-DNEXT681"])
    return flags


# ---------------------------------------------------------------------------
# Harness 1: verbatim touch681.h + touch681_net.h + cmd678.h + BearSSL AEAD
# ---------------------------------------------------------------------------
NET_HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define NET678 1
#define NET680 1
#define NET681 1
#define TCP_SND_QUEUELEN 16u
#define TCP_WRITE_FLAG_COPY 1u
#define ERR_OK 0
typedef uint16_t u16_t;
typedef int err_t;
typedef unsigned U;

struct tcp_pcb { unsigned id; };

static unsigned g_tick = 1000u;
static unsigned g_sndbuf = 4096u;
static unsigned g_sndq = 0u;
static int g_write_rc = ERR_OK;
static int g_output_rc = ERR_OK;
static unsigned g_abort_cnt = 0u;
static unsigned g_err_cb_cleared = 0u;
static unsigned g_write_cnt = 0u;
static unsigned g_output_cnt = 0u;
static unsigned g_last_write_len = 0u;
static unsigned char g_tx_stream[65536];
static unsigned g_tx_pos = 0u;
static unsigned g_tx_lens[256];
static unsigned g_tx_lens_n = 0u;

unsigned GetTickCount(void) { return g_tick; }
unsigned InterlockedCompareExchange(volatile unsigned *p, unsigned ex, unsigned cmp) {
    unsigned old = *p;
    if (old == cmp) *p = ex;
    return old;
}

static unsigned tcp_sndbuf(struct tcp_pcb *p) { (void)p; return g_sndbuf; }
static unsigned tcp_sndqueuelen(struct tcp_pcb *p) { (void)p; return g_sndq; }
static int tcp_write(struct tcp_pcb *p, const void *data, u16_t len, unsigned flags) {
    (void)p; (void)flags;
    if (g_write_rc != ERR_OK) return g_write_rc;
    if (g_tx_pos + len <= sizeof(g_tx_stream)) {
        memcpy(g_tx_stream + g_tx_pos, data, len);
        g_tx_pos += len;
    }
    if (g_tx_lens_n < 256u) g_tx_lens[g_tx_lens_n++] = len;
    g_last_write_len = len;
    g_write_cnt++;
    return ERR_OK;
}
static int tcp_output(struct tcp_pcb *p) {
    (void)p;
    g_output_cnt++;
    return g_output_rc;
}
static void tcp_err(struct tcp_pcb *p, void (*cb)(void *, err_t)) {
    (void)p;
    if (!cb) g_err_cb_cleared++;
}
static void tcp_abort(struct tcp_pcb *p) { (void)p; g_abort_cnt++; }

#include "net633/cmd678.h"
#include "net633/vid680_ring.h"

static struct tcp_pcb g_ev_pcb = { 7001u };
static struct tcp_pcb *evPcb678 = 0;
static Cmd678 cmd678;
static VidRing680 g_ring;
static struct { VidRing680 *vid_ring; } scr676;

#include "net633/touch681_net.h"

static unsigned char g_plain_out[256];
static unsigned char g_key_buf[32];

unsigned h_reset_all(unsigned origin_ms) {
    memset(&g_ring, 0, sizeof(g_ring));
    memset(&cmd678, 0, sizeof(cmd678));
    g_tick = origin_ms ? origin_ms : 1000u;
    g_ring.magic = VID680_MAGIC;
    g_ring.input681.magic = T681_MAGIC;
    g_ring.input681.origin = g_tick;
    g_ring.input681.epoch = 1u;
    scr676.vid_ring = &g_ring;
    evPcb678 = &g_ev_pcb;
    for (unsigned i = 0; i < 32u; i++) g_key_buf[i] = (unsigned char)(0x11u + i);
    cmd678_set_ev_key(&cmd678, g_key_buf);
    g_sndbuf = 4096u; g_sndq = 0u;
    g_write_rc = ERR_OK; g_output_rc = ERR_OK;
    g_abort_cnt = 0u; g_err_cb_cleared = 0u;
    g_write_cnt = 0u; g_output_cnt = 0u; g_last_write_len = 0u;
    g_tx_pos = 0u; g_tx_lens_n = 0u;
    memset(g_tx_stream, 0, sizeof(g_tx_stream));
    memset(g_tx_lens, 0, sizeof(g_tx_lens));
    return 1u;
}
unsigned h_plain(unsigned seq, unsigned kind, unsigned x, unsigned y) {
    memset(g_plain_out, 0, sizeof(g_plain_out));
    return (unsigned)touch681_plain(g_plain_out, seq, t681_code(kind, x, y));
}
unsigned h_plain_ptr(void) { return (unsigned)(uintptr_t)g_plain_out; }
unsigned h_tx_ptr(void) { return (unsigned)(uintptr_t)g_tx_stream; }
unsigned h_tx_lens_ptr(void) { return (unsigned)(uintptr_t)g_tx_lens; }
unsigned h_ring_ptr(void) { return (unsigned)(uintptr_t)&g_ring; }
unsigned h_input_ptr(void) { return (unsigned)(uintptr_t)&g_ring.input681; }
unsigned h_key_ptr(void) { return (unsigned)(uintptr_t)g_key_buf; }
unsigned h_set_tick(unsigned t) { g_tick = t; return g_tick; }
unsigned h_set_net(unsigned sndbuf, unsigned sndq, int wrc, int orc) {
    g_sndbuf = sndbuf; g_sndq = sndq; g_write_rc = wrc; g_output_rc = orc; return 1u;
}
unsigned h_set_ev_pcb(unsigned present) { evPcb678 = present ? &g_ev_pcb : 0; return present; }
unsigned h_set_ev_key_ready(unsigned r) { cmd678.ev_key_ready = (uint8_t)r; return r; }
unsigned h_put(unsigned gen, unsigned kind, unsigned x, unsigned y) {
    return (unsigned)t681_put(&g_ring.input681, gen, kind, x, y);
}
unsigned h_pump(unsigned valid, unsigned stop) {
    touch681_pump((int)valid, (int)stop);
    return g_write_cnt;
}
unsigned h_reset_touch(unsigned same_event) {
    touch681_reset((int)same_event);
    return g_ring.input681.epoch;
}
unsigned h_measure_rx(unsigned bytes, unsigned frames) {
    t681_measure_rx(&g_ring.input681, bytes, frames);
    return 1u;
}
unsigned h_get_stat(unsigned idx) {
    switch (idx) {
        case 0: return g_tx_pos;
        case 1: return g_tx_lens_n;
        case 2: return g_write_cnt;
        case 3: return g_output_cnt;
        case 4: return g_abort_cnt;
        case 5: return g_err_cb_cleared;
        case 6: return evPcb678 ? 1u : 0u;
        case 7: return g_ring.input681.ready;
        case 8: return g_ring.input681.epoch;
        case 9: return g_ring.input681.wire;
        case 10: return g_ring.input681.release;
        case 11: return g_ring.input681.wr;
        case 12: return g_ring.input681.rd;
        case 13: return (unsigned)cmd678.ev_write_nonce;
        case 14: return cmd678.ev_cseq;
        default: return 0xffffffffu;
    }
}
unsigned h_get_v(unsigned idx) { return idx < I681_COUNT ? g_ring.input681.v[idx] : 0xffffffffu; }
'''


# ---------------------------------------------------------------------------
# Harness 2: verbatim probe/swap.c (-DUSB_CHILD) for 6.80 repro, 6.81 UI & reports
# ---------------------------------------------------------------------------
SWAP_MOCKS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../drive_marker.h"

typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#define BAD 0xffffffffu

typedef int (*Proc)(U,U,U,U);
typedef struct { U style; Proc proc; int cls,win; U module,icon,cursor,bg; const C *menu,*name; } Class;
typedef struct { int height,width,rotation,orientation,weight; unsigned char options[8]; C face[32]; } Font;
typedef struct { int x,y,r,b; } Rect;
typedef struct { int l, t, r, b; } Rect680;

extern unsigned g_tick;
extern unsigned g_capture_hwnd, g_mock_reenter_capture, g_mock_in_release, g_mock_win_h;
extern unsigned g_mock_cvr_dst_rc;
extern unsigned g_last_dst_x, g_last_dst_y, g_last_dst_w, g_last_dst_h;
extern unsigned g_last_rect_w, g_last_rect_h;
extern unsigned g_saved_bytes;
extern unsigned char g_saved_buf[90000];
extern unsigned g_read_kind, g_read_pos, g_marker_pos;
extern U g_queue_msgs[8][16];
extern unsigned g_queue_rd, g_queue_wr;
extern void *g_ring_ptr;
extern void call_log_add(unsigned id);
extern unsigned mock_dispatch_window(unsigned msg, unsigned w, unsigned l);

static unsigned g_msg_box_ans = 1u;

void *LocalAlloc(unsigned int flags, unsigned int bytes) { (void)flags; (void)bytes; return 0; }
void *LocalFree(void *ptr) { (void)ptr; return 0; }

U GetModuleFileNameW(void *m, C *buf, U cap) {
    (void)m;
    static const C p[] = L"\\Temp\\IPSD681.EXE";
    U n = 0;
    while (p[n] && n + 1u < cap) { buf[n] = p[n]; n++; }
    buf[n] = 0;
    return n;
}
U GetModuleHandleW(const C *name) { (void)name; return 0x1000u; }
U GetLastError(void) { return 0u; }
U GetTickCount(void) { return g_tick; }
int GetSystemMetrics(int idx) { return idx == 0 ? 800 : 480; }
U MessageBoxW(U h, const C *txt, const C *cap, U flags) { (void)h; (void)txt; (void)cap; (void)flags; return g_msg_box_ans; }
static int wstr_ends(const C *s, const C *suf) {
    U n = 0, m = 0;
    while (s[n]) n++;
    while (suf[m]) m++;
    if (m > n) return 0;
    for (U i = 0; i < m; i++) if (s[n - m + i] != suf[i]) return 0;
    return 1;
}
static int wstr_eq(const C *a, const C *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {
    (void)b; (void)c; (void)d; (void)e; (void)f;
    if ((a & 0x40000000u) != 0u) {
        g_saved_bytes = 0u;
        g_read_pos = 0u;
        g_read_kind = 2u;
    } else if (wstr_ends(p, L"CP10.ID")) {
        g_read_kind = 1u;
        g_marker_pos = 0u;
    } else {
        g_read_kind = 2u;
        g_read_pos = 0u;
    }
    return 0x7001u;
}
U CloseHandle(U h) { (void)h; return 1u; }
U ReadFile(U h, void *buf, U n, U *got, void *ov) {
    (void)h; (void)ov;
    unsigned char *dst = (unsigned char *)buf;
    U take = 0u;
    if (g_read_kind == 1u) {
        U total = (U)sizeof(drive_marker);
        if (g_marker_pos < total) {
            take = total - g_marker_pos;
            if (take > n) take = n;
            memcpy(dst, drive_marker + g_marker_pos, take);
            g_marker_pos += take;
        }
    } else if (g_read_kind == 2u) {
        if (g_read_pos < g_saved_bytes) {
            take = g_saved_bytes - g_read_pos;
            if (take > n) take = n;
            memcpy(dst, g_saved_buf + g_read_pos, take);
            g_read_pos += take;
        }
    }
    if (got) *got = take;
    return 1u;
}
U WriteFile(U h, const void *buf, U n, U *putn, void *ov) {
    (void)h; (void)ov;
    if (g_saved_bytes + n <= sizeof(g_saved_buf)) {
        memcpy(g_saved_buf + g_saved_bytes, buf, n);
    }
    g_saved_bytes += n;
    if (putn) *putn = n;
    return 1u;
}
U WaitForSingleObject(U h, U ms) { (void)h; (void)ms; return 0u; }
U CreateFileMappingW(U a, void *b, U c, U d, U e, const C *name) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)name;
    return 0x2001u;
}
void *MapViewOfFile(U h, U a, U b, U c, U d) {
    (void)a; (void)b; (void)c; (void)d; (void)h;
    return g_ring_ptr;
}
U UnmapViewOfFile(void *p) { (void)p; return 1u; }
U InterlockedCompareExchange(volatile U *p, U ex, U cmp) {
    U old = *p;
    if (old == cmp) *p = ex;
    return old;
}
U RegisterClassW(Class *c) { (void)c; return 1u; }
U CreateWindowExW(U a, const C *b, const C *c, U d, int e, int f, int g, int h, U i, U j, U k, void *l) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; (void)k; (void)l;
    return g_mock_win_h;
}
int DefWindowProcW(U h, U m, U w, U l) { (void)h; (void)m; (void)w; (void)l; return 0; }
U ShowWindow(U h, U cmd) { (void)h; (void)cmd; return 1u; }
U UpdateWindow(U h) { (void)h; return 1u; }
U DestroyWindow(U h) { (void)h; call_log_add(99u); return 1u; }
U InvalidateRect(U h, Rect *r, U erase) { (void)h; (void)r; (void)erase; return 1u; }
U SetTimer(U h, U id, U ms, void *fn) { (void)h; (void)id; (void)ms; (void)fn; return 1u; }
U KillTimer(U h, U id) { (void)h; (void)id; return 1u; }
int GetMessageW(void *msg, U h, U a, U b) {
    (void)h; (void)a; (void)b;
    if (g_queue_rd >= g_queue_wr) return 0;
    memcpy(msg, g_queue_msgs[g_queue_rd++], sizeof(g_queue_msgs[0]));
    return 1;
}
int DispatchMessageW(void *msg) {
    U *m = (U *)msg;
    return (int)mock_dispatch_window(m[0], m[1], m[2]);
}
void PostQuitMessage(int code) { (void)code; }
U BeginPaint(U h, void *ps) { (void)h; (void)ps; return 0x3001u; }
U EndPaint(U h, void *ps) { (void)h; (void)ps; return 1u; }
U GetDC(U h) { (void)h; return 0x3002u; }
U ReleaseDC(U h, U dc) { (void)h; (void)dc; return 1u; }
U CreateFontIndirectW(Font *f) { (void)f; return 0x4001u; }
U CreateSolidBrush(U c) { (void)c; return 0x4002u; }
U DeleteObject(U o) { (void)o; return 1u; }
U SelectObject(U dc, U o) { (void)dc; (void)o; return 0x4003u; }
int DrawTextW(U dc, const C *s, int n, Rect *r, U f) { (void)dc; (void)s; (void)n; (void)r; (void)f; return 1; }
int FillRect(U dc, Rect *r, U b) { (void)dc; (void)r; (void)b; return 1; }
U SetBkMode(U dc, U m) { (void)dc; (void)m; return 1u; }
U SetTextColor(U dc, U c) { (void)dc; (void)c; return 0u; }
U CreateCompatibleDC(U dc) { (void)dc; return 0; }
U CreateCompatibleBitmap(U dc, int w, int h) { (void)dc; (void)w; (void)h; return 0; }
U DeleteDC(U dc) { (void)dc; return 1u; }
U BitBlt(U a, int b, int c, int d, int e, U f, int g, int h, U i) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return 1u;
}

static U mock_SetCapture(U h) {
    U old = g_capture_hwnd;
    g_capture_hwnd = h;
    call_log_add(1u);
    return old;
}
static U mock_GetCapture(void) { return g_capture_hwnd; }
static U mock_ReleaseCapture(void) {
    call_log_add(2u);
    g_capture_hwnd = 0u;
    if (g_mock_reenter_capture && !g_mock_in_release) {
        g_mock_in_release = 1u;
        (void)mock_dispatch_window(0x215u, 0u, 0u);
        g_mock_in_release = 0u;
    }
    return 1u;
}
static U mock_GetFileAttributesW(const C *p) { (void)p; return BAD; }
static U mock_LoadLibraryW(const C *p) { (void)p; return 0u; }
static U mock_FreeLibrary(U h) { (void)h; return 1u; }
static U mock_RegOpenKeyExW(U root, const C *sub, U opt, U sam, U *out) {
    (void)root; (void)opt; (void)sam;
    if (wstr_eq(sub, L"Drivers\\USB\\LoadClients")) { if (out) *out = 1u; return 0u; }
    if (out) *out = 0u;
    return 2u;
}
static U mock_RegCloseKey(U h) { (void)h; return 0u; }
static U mock_RegDeleteKeyW(U root, const C *sub) { (void)root; (void)sub; return 0u; }
static U mock_DeleteFileW(const C *p) { (void)p; return 1u; }

void *GetProcAddressW(U mod, const C *name) {
    (void)mod;
    if (wstr_eq(name, L"SetCapture")) return (void *)mock_SetCapture;
    if (wstr_eq(name, L"GetCapture")) return (void *)mock_GetCapture;
    if (wstr_eq(name, L"ReleaseCapture")) return (void *)mock_ReleaseCapture;
    if (wstr_eq(name, L"GetFileAttributesW")) return (void *)mock_GetFileAttributesW;
    if (wstr_eq(name, L"LoadLibraryW")) return (void *)mock_LoadLibraryW;
    if (wstr_eq(name, L"FreeLibrary")) return (void *)mock_FreeLibrary;
    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;
    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;
    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;
    if (wstr_eq(name, L"DeleteFileW")) return (void *)mock_DeleteFileW;
    return 0;
}

int mock_cvr_setfmt(void *vr, U fmt, U w, U h, const Rect680 *src, U *y, U *uv) {
    (void)vr; (void)fmt; (void)src;
    g_last_rect_w = w; g_last_rect_h = h;
    *y = (w + 15u) & ~15u;
    *uv = *y >> 1;
    return 0;
}
int mock_cvr_setdisp(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
int mock_cvr_setdst(void *vr, U x, U y, U w, U h) {
    (void)vr;
    g_last_dst_x = x; g_last_dst_y = y; g_last_dst_w = w; g_last_dst_h = h;
    return (int)g_mock_cvr_dst_rc;
}
int mock_cvr_setlayer(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
'''

SWAP_HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define entry swap_entry
#include "probe/swap.c"
#undef entry

unsigned g_tick = 10000u;
unsigned g_capture_hwnd = 0u;
unsigned g_mock_reenter_capture = 0u;
unsigned g_call_log[64];
unsigned g_call_n = 0u;
unsigned g_mock_cvr_dst_rc = 0u;
unsigned g_last_dst_x = 0xffffffffu, g_last_dst_y = 0xffffffffu;
unsigned g_last_dst_w = 0xffffffffu, g_last_dst_h = 0xffffffffu;
unsigned g_last_rect_w = 0u, g_last_rect_h = 0u;
unsigned g_saved_bytes = 0u;
unsigned char g_saved_buf[90000];
unsigned g_read_kind = 0u;
unsigned g_read_pos = 0u, g_marker_pos = 0u;
unsigned g_mock_in_release = 0u;
unsigned g_mock_win_h = 0x5555u;
unsigned char g_mock_vr[16];
U g_queue_msgs[8][16];
unsigned g_queue_rd = 0u, g_queue_wr = 0u;
void *g_ring_ptr = 0;

#ifdef NEXT680
static VidRing680 g_ring_storage;
#endif

void call_log_add(unsigned id) {
    if (g_call_n < 64u) g_call_log[g_call_n++] = id;
}
unsigned mock_dispatch_window(unsigned msg, unsigned w, unsigned l) {
    return (unsigned)window(g_mock_win_h, msg, w, l);
}
static int wstr_eq(const C *a, const C *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
extern int mock_cvr_setfmt(void *vr, U fmt, U w, U h, const Rect680 *src, U *y, U *uv);
extern int mock_cvr_setdisp(void *vr, U a, U b, U c);
extern int mock_cvr_setdst(void *vr, U x, U y, U w, U h);
extern int mock_cvr_setlayer(void *vr, U a, U b, U c);

/* Real swap.c symbols wrapped for ARM unit verification */
static Session20 g_sess;

unsigned h_init_ui(unsigned video_active, unsigned tick) {
    g_tick = tick ? tick : 10000u;
    core = GetModuleHandleW(L"coredll.dll");
    (void)reg12();
    g_ring_ptr = &g_ring_storage;
    started = 5000u;
    g_capture_hwnd = 0u;
    g_mock_reenter_capture = 0u;
    g_call_n = 0u;
    memset(g_call_log, 0, sizeof(g_call_log));
    snap = (Snapshot *)&g_sess;
    memset(&g_sess, 0, sizeof(g_sess));
    g_sess.first.gate = DONE12;
    g_sess.attempted = 1u;
    g_sess.after.gate = DONE12;
    g_sess.after.step = 25u;
    phase = WAIT_PHONE;
    playing = 1u;
    pressed = 0u;
    remaining = 120u;
    stopping23 = 0u;
    stopCause23 = 0;
    stopAt23 = 0u;
    stopSlot23 = 0u;
    stopStep23 = 0u;
    waiting20 = 1u;
    wait20 = 5000u;
    secondSeen23 = 1u;
    secondAt23 = 5000u;
    clean = 1u;
    owned12 = 0u;
    regcode = 0u;
    dllGone = 1u;
    preWiped46 = 1u;
    len = 0u;
    g_queue_rd = g_queue_wr = 0u;
    memset(&vid680, 0, sizeof(vid680));
    memset(&g_ring_storage, 0, sizeof(g_ring_storage));
    vid680.ring = &g_ring_storage;
    vid680.ring->magic = VID680_MAGIC;
    vid680.vr = g_mock_vr;
    vid680.cvrSetFmt = mock_cvr_setfmt;
    vid680.cvrSetDisp = mock_cvr_setdisp;
    vid680.cvrSetDst = mock_cvr_setdst;
    vid680.cvrSetLayer = mock_cvr_setlayer;
#ifdef NEXT681
    ui681_start(g_mock_win_h);
    vid680.ring->input681.origin = started;
    vid680.ring->input681.epoch = 1u;
    vid680.ring->input681.magic = T681_MAGIC;
    vid680.ring->input681.ready = 1u;
    vid681Scene = 1u;
    vid681Config = 1u;
#endif
    if (video_active) {
        vid680.hdrOk = 1u;
        vid680.renOk = 1u;
        vid680.flags = V680_F_RENDERED | V680_F_SW_MODE | V680_F_HDR_OK | V680_F_HW_INIT_OK | V680_F_RING_OK;
#ifdef NEXT681
        M681(&vid680.ring->input681, FrameAt) = 1000u;
        M681(&vid680.ring->input681, LastRenderAt) = 1000u;
        ui681_poll(g_mock_win_h);
#endif
    }
    return 1u;
}
unsigned h_set_tick(unsigned t) { g_tick = t; return g_tick; }
unsigned h_set_phase(unsigned p, unsigned pl) { phase = p; playing = pl; return phase; }
unsigned h_set_pressed(unsigned p) { pressed = p; return pressed; }
unsigned h_set_reenter(unsigned r) { g_mock_reenter_capture = r; return r; }
unsigned h_set_cvr_rc(unsigned rc) { g_mock_cvr_dst_rc = rc; return rc; }
unsigned h_set_ready(unsigned r) {
#ifdef NEXT681
    vid680.ring->input681.ready = r;
    vid681Scene = r;
    vid681Config = 1u;
#else
    (void)r;
#endif
    return r;
}
unsigned h_set_vid_active(unsigned a) {
    if (a) {
        vid680.hdrOk = 1u;
        vid680.renOk = 1u;
        vid680.tornDown = 0u;
        vid680.flags |= V680_F_RENDERED | V680_F_HDR_OK;
    } else {
        vid680.flags &= ~V680_F_RENDERED;
    }
    return a;
}
unsigned h_setup_vr(unsigned w, unsigned h) {
    g_last_dst_x = g_last_dst_y = g_last_dst_w = g_last_dst_h = 0xffffffffu;
    return (unsigned)vid680_setup_vr(w, h);
}
unsigned h_msg(unsigned msg, unsigned w, unsigned l) {
    return (unsigned)window(g_mock_win_h, msg, w, l);
}
unsigned h_msg_queued(unsigned msg, unsigned w, unsigned l, unsigned msg_tick) {
#ifdef NEXT681
    ui681.msgTick = msg_tick;
    ui681.msgValid = (msg >= 0x200u && msg <= 0x202u) ? 1u : 0u;
    int rc = window(g_mock_win_h, msg, w, l);
    ui681.msgValid = 0u;
    return (unsigned)rc;
#else
    (void)msg_tick;
    return (unsigned)window(g_mock_win_h, msg, w, l);
#endif
}
unsigned h_finish(void) { finish12(g_mock_win_h, L"secondCallback"); return phase; }
static unsigned stopSource_is_button(void);
unsigned h_get_state(unsigned idx) {
    switch (idx) {
        case 0: return stopping23;
        case 1: return pressed;
        case 2: return phase;
        case 3: return playing;
        case 4: return g_capture_hwnd;
        case 5: return g_call_n;
        case 6: return g_last_dst_x;
        case 7: return g_last_dst_y;
        case 8: return g_last_dst_w;
        case 9: return g_last_dst_h;
        case 10: return vid680.initErr;
        case 11: return stopSource_is_button();
        case 12: return g_saved_bytes;
#ifdef NEXT681
        case 13: return ui681.active;
        case 14: return ui681.confirm;
        case 15: return ui681.owner;
        case 16: return ui681.closing;
        case 17: return ui681.focused;
        case 18: return vid680.ring ? vid680.ring->input681.wr : 0u;
        case 19: return vid680.ring ? vid680.ring->input681.rd : 0u;
#endif
        default: return 0xffffffffu;
    }
}
static unsigned stopSource_is_button(void) {
    return (stopCause23 && wstr_eq(stopCause23, L"button")) ? 1u : 0u;
}
unsigned h_call_log(unsigned i) { return i < g_call_n ? g_call_log[i] : 0xffffffffu; }
unsigned h_ui681_v(unsigned idx) {
#ifdef NEXT681
    if (idx >= I681_COUNT) return 0xffffffffu;
    return vid680.ring ? vid680.ring->input681.v[idx] : inputResult681[idx];
#else
    (void)idx; return 0u;
#endif
}
unsigned h_q_slot(unsigned idx, unsigned field) {
#ifdef NEXT681
    InputSlot681 *s = &vid680.ring->input681.q[idx & (T681_CAP - 1u)];
    return field == 0 ? s->code : field == 1 ? s->tick : s->gen;
#else
    (void)idx; (void)field; return 0u;
#endif
}
unsigned h_saved_ptr(void) { return (unsigned)(uintptr_t)g_saved_buf; }
unsigned h_report_ptr(void) { return (unsigned)(uintptr_t)report; }
unsigned h_report_len(void) { return len; }
unsigned h_ring_ptr(void) { return (unsigned)(uintptr_t)&g_ring_storage; }
unsigned h_snap_ptr(void) { return (unsigned)(uintptr_t)&g_sess; }
unsigned h_vid_ptr(void) { return (unsigned)(uintptr_t)&vid680; }
unsigned h_res_ptr(void) {
#ifdef NEXT681
    return (unsigned)(uintptr_t)inputResult681;
#else
    return 0u;
#endif
}
unsigned h_initial_ptr(void) { return (unsigned)(uintptr_t)&initial; }

#ifdef NEXT681
static void fill_u32_range(volatile U *p, U n, U val) {
    for (U i = 0; i < n; i++) p[i] = val;
}

unsigned h_emit_report_mode(unsigned mode, unsigned force_compact) {
    /* mode 0: round-trip edge values (plain or compact)
       mode 1: absolute worst-case full load via real finish12 + RETURN_DISK save
       mode 2: realistic valid 6.81 full-trace report via real finish12 + RETURN_DISK save */
    len = 0u;
    g_tick = 150000u;
    core = GetModuleHandleW(L"coredll.dll");
    (void)reg12();
    g_ring_ptr = &g_ring_storage;
    started = 10000u;
    armed = 1u;
    got = 1u;
    status12 = VALID12;
    clean = 1u;
    owned12 = 0u;
    regcode = 0u;
    dllGone = 1u;
    preWiped46 = 1u;
    stopping23 = 1u;
    stopCause23 = L"button";
    stopAt23 = 135000u;
    stopSlot23 = 2u;
    stopStep23 = 25u;
    firstSeen23 = 1u; firstAt23 = 10500u;
    waiting20 = 1u; wait20 = 11000u;
    secondSeen23 = 1u; secondAt23 = 12000u;
    memset(&initial, 0, sizeof(initial));
    memset(&vid680, 0, sizeof(vid680));
    memset(inputResult681, 0, sizeof(inputResult681));
    snap = (Snapshot *)&g_sess;
    memset(&g_sess, 0, sizeof(g_sess));
    playing = 0u;
    snap->gate = DONE12;
    snap->status = VALID12;
    snap->lookup = 1u;
    snap->interfaces = 8u;
    snap->config = 6u;
    snap->configs = 6u;

    Session20 *x = session20();
    Timing640Stat *tm = &x->timing640;
    x->attempted = 1u;
    x->first.gate = DONE12;
    x->first.mode.stop = 1u;
    x->after.gate = DONE12;
    x->after.mode.stop = 1u;
    x->after.step = 25u;
    x->pair.dllWiped = 1u;

    if (mode == 0u) {
        /* Lossless round-trip stress: equal timestamps, edge uint32s, and values
           whose standard base-64 would spell 'HostID' if uppercase came first. */
        Trace666 *t6 = &tm->trace666;
        Trace668 *t8 = &tm->trace668;
        t6->polls = 6u;
        t6->sends = 4u;
        t6->lost = 0u;
        /* Poll meta encodes (len<<16)|kind; send meta encodes (prior_polls<<8)|(reason<<5)|rc */
        t6->pollAt[0] = 0u;          t6->pollMeta[0] = 2u;
        t6->pollAt[1] = 1u;          t6->pollMeta[1] = (128u << 16) | 0x4300u;
        t6->pollAt[2] = 0x7fffffffu; t6->pollMeta[2] = 0x80000000u;
        t6->pollAt[3] = 0x7fffffffu; t6->pollMeta[3] = 0xffffffffu;
        /* Values targeting 'HostID' pattern under A-Z base64: H=7,o=40,s=44,t=45,I=8,D=3 */
        U host_id_bits = (7u << 30) | (40u << 24) | (44u << 18) | (45u << 12) | (8u << 6) | 3u;
        t6->pollAt[4] = host_id_bits & 0xffffffffu; t6->pollMeta[4] = 0x1e2c5203u;
        t6->pollAt[5] = 0xffffffffu; t6->pollMeta[5] = 0x07ffffffu;
        t6->sendAt[0] = 0u;          t6->sendMeta[0] = (0u << 8) | (1u << 5) | 0u;
        t6->sendAt[1] = 1u;          t6->sendMeta[1] = (2u << 8) | (4u << 5) | 31u;
        t6->sendAt[2] = 1u;          t6->sendMeta[2] = (2u << 8) | (2u << 5) | 4u;
        t6->sendAt[3] = 0xffffffffu; t6->sendMeta[3] = (6u << 8) | (5u << 5) | 17u;

        t8->count = 4u; t8->lost = 0u; t8->lastCtrlAt = 0x80000000u;
        t8->ndCount = 8u; t8->ndLost = 0u;
        for (U i = 0; i < 4u; i++) {
            U base = i == 0 ? 0u : i == 1 ? 1u : i == 2 ? 0x7fffffffu : 0xffffffffu;
            t8->at[i] = base;
            t8->reason[i] = (i % 5u) + 1u;
            t8->rc[i] = i * 7u;
            t8->ready[i] = i;
            t8->netState[i] = i % 3u;
            t8->ndState[i] = i % 7u;
            t8->ndSeen[i] = base ^ 0x55aa55aau;
            t8->ndQueued[i] = i & 1u;
            t8->phone[i] = 0x1e2c5203u ^ i;
            t8->rxBlocks[i] = base;
            t8->frIPv6[i] = 0x80000000u + i;
            t8->frTCP[i] = 0x7fffffffu - i;
            t8->syn[i] = i;
            t8->accepted[i] = i & 1u;
            t8->bytes[i] = base;
            t8->queued[i] = 1234567890u + i;
            t8->submitted[i] = 987654321u + i;
            t8->full[i] = 0xffffffffu;
            t8->nsFull[i] = 0x00000001u;
            t8->naFull[i] = 0x00000000u;
            t8->failures[i] = 42u;
            t8->inPending[i] = i & 1u;
            t8->pollMsg[i] = 11u;
            t8->pollTimeout[i] = 22u;
            t8->pollError[i] = 33u;
            t8->lastCtrlMs[i] = base;
        }
        for (U i = 0; i < 8u; i++) {
            t8->ndAt[i] = i == 7 ? 0xffffffffu : i * 10000u;
            t8->ndStateHist[i] = i % 7u;
            t8->ndQueuedHist[i] = i & 1u;
        }
        useCompact681 = force_compact ? 1u : 0u;
        len = 0u;
        if (force_compact) {
            compact666_681(t6);
            compact668_681(t8);
        } else {
            report666(t6);
            report668(t8);
        }
        add(L"lwTNDState=0\r\n");
        useCompact681 = 0u;
        return len;
    }

    if (mode == 1u) {
        /* Absolute worst-case capacity stress: every counter = 0xffffffff,
           8 full configs, 8 full interfaces, 240 P + 243 S + 4 A68 + 8 N68,
           160 localUsbCount, longest Finish reason L"videoTimerFailed". */
        initial.count = 160u;
        for (U i = 0; i < 160u; i++) initial.list[i].usb = 1u;
        fill_u32_range((volatile U *)&g_sess, sizeof(g_sess) / 4u, 0xffffffffu);
        snap->gate = DONE12; snap->status = VALID12; snap->lookup = 1u; snap->interfaces = 8u;
        for (U i = 0; i < 8u; i++) {
            snap->functions[i].result = 1u;
            snap->functions[i].number = i;
            snap->functions[i].alternate = 0u;
            snap->functions[i].bytes = 0xffffffffu;
            snap->functions[i].cls = 255u;
            snap->functions[i].sub = 254u;
            snap->functions[i].protocol = 255u;
            snap->functions[i].endpoints = 15u;
            snap->mode.rows[i].value = i + 1u;
            snap->mode.rows[i].length = 0xffffffffu;
            snap->mode.rows[i].interfaces = 15u;
            snap->mode.rows[i].features = 15u;
        }
        snap->mode.result = 1u;
        fill_u32_range((volatile U *)&x->pair, sizeof(x->pair) / 4u, 0xffffffffu);
        fill_u32_range((volatile U *)tm, sizeof(*tm) / 4u, 0xffffffffu);
        tm->trace666.polls = POLLS666;
        tm->trace666.sends = SENDS666;
        tm->trace666.lost = 0xffffffffu;
        for (U i = 0; i < POLLS666; i++) {
            tm->trace666.pollAt[i] = 0xffffffffu;
            tm->trace666.pollMeta[i] = 0xffffffffu;
        }
        for (U i = 0; i < SENDS666; i++) {
            tm->trace666.sendAt[i] = 0xffffffffu;
            tm->trace666.sendMeta[i] = (unsigned short)(((i <= POLLS666 ? i : POLLS666) << 8) | 0xffu);
        }
        tm->trace668.count = SNAP668;
        tm->trace668.ndCount = ND668;
        for (U i = 0; i < I681_COUNT; i++) inputResult681[i] = 0xffffffffu;
        vid680.flags = 0xffffffffu; vid680.ringOk = 1u; vid680.pushed = 0xffffffffu;
        vid680.dropFull = 0xffffffffu; vid680.dropBig = 0xffffffffu; vid680.badNal = 0xffffffffu;
        vid680.hwInit = 1u; vid680.initErr = 0xffffffffu; vid680.hdrOk = 1u; vid680.hdrErr = 0xffffffffu;
        vid680.width = 1920u; vid680.height = 1088u; vid680.decOk = 0xffffffffu; vid680.decErr = 0xffffffffu;
        vid680.renOk = 0xffffffffu; vid680.renErr = 0xffffffffu; vid680.fbRenOk = 0xffffffffu;
        vid680.nullSurf = 0xffffffffu; vid680.drainCnt = 0xffffffffu; vid680.waitIdr = 0xffffffffu;
        vid680.lastProcErr = 0xffffffffu; vid680.maxDecMs = 0xffffffffu; vid680.maxRenMs = 0xffffffffu;
        regcode = 0xffffffffu;
        clean = 1u;
        owned12 = 0u;
        dllGone = 1u;
        g_ring_storage.magic = VID680_MAGIC;
        g_ring_storage.input681.magic = T681_MAGIC;
        for (U i = 0; i < I681_COUNT; i++) g_ring_storage.input681.v[i] = 0xffffffffu;
        vid680.ring = &g_ring_storage;
        /* Emit header + localUsbCount + host15 + finish12 + save */
        put(0xfeff);
        add(L"CEProbe 6.81 / 05AC:12A8 / cfg6 NCM 3/4 single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
        add(L"Launcher exited; drive marker OK\r\n");
        field(L"localUsbCount=", 160u); add(L"\r\n");
        host15();
        finish12(g_mock_win_h, L"videoTimerFailed");
        clean = 1u; regcode = 0xffffffffu; dllGone = 0xffffffffu;
        /* Simulate user tapping Save on RETURN_DISK */
        video_click(g_mock_win_h, 10u + RETURN_DISK);
        return g_saved_bytes;
    }

    /* mode 2: realistic valid 6.81 full-trace report (plain or forced-compact) */
    initial.count = 3u;
    initial.list[0].usb = 1u;
    snap->mode.result = 1u;
    snap->mode.rows[0].value = 6u;
    snap->mode.rows[0].length = 64u;
    snap->mode.rows[0].interfaces = 4u;
    snap->mode.rows[0].features = 6u;
    x->pair.dllWiped = 1u;
    x->pair.ncmFirstStartMs = 1200u;
    x->pair.ncmStartCount = 1u;
    x->pair.ncmStartAgainMs = 0u;
    tm->flags = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4);
    tm->ready = 1u;
    tm->bootMs = 100u;
    tm->readyMs = 200u;
    tm->startAtMs = 1200u;
    tm->startDoneMs = 1210u;
    tm->pumpMs = 100u;
    tm->poll = POLLS666;
    tm->pollMsg = 0u;
    tm->pollTimeout = POLLS666;
    tm->pollError = 0u;
    tm->pollStored = 0u;
    tm->pollMore = 0u;
    tm->schedArmedAtStart = 0u;
    tm->trace666.polls = POLLS666;
    tm->trace666.sends = 1u;
    tm->trace666.lost = 0u;
    for (U i = 0; i < POLLS666; i++) {
        tm->trace666.pollAt[i] = 1500u + i * 250u;
        tm->trace666.pollMeta[i] = 2u;
    }
    tm->trace666.sendAt[0] = 1200u;
    tm->trace666.sendMeta[0] = (0u << 8) | (5u << 5) | 0u;
    tm->trace668.count = 1u;
    tm->trace668.lost = 0u;
    tm->trace668.lastCtrlAt = 0u;
    tm->trace668.ndCount = 2u;
    tm->trace668.ndLost = 0u;
    tm->trace668.at[0] = 1200u;
    tm->trace668.reason[0] = 5u;
    tm->trace668.rc[0] = 0u;
    tm->trace668.ndAt[0] = 500u; tm->trace668.ndStateHist[0] = 1u; tm->trace668.ndQueuedHist[0] = 0u;
    tm->trace668.ndAt[1] = 800u; tm->trace668.ndStateHist[1] = 2u; tm->trace668.ndQueuedHist[1] = 1u;
    tm->postm4_670[P670_Setup1Seen] = 1u;
    tm->postm4_670[P670_Setup2Seen] = 1u;
    tm->postm4_670[P670_RecordSeen] = 1u;
    tm->postm4_670[P670_CommandSeen] = 3u;
    tm->postm4_670[P670_FeedbackSeen] = 10u;
    tm->postm4_670[P670_ScrAccepted] = 1u;
    tm->postm4_670[P670_ScrRxBytes] = 10000u;
    tm->postm4_670[P670_EvAccepted] = 1u;
    tm->postm4_670[P670_EvRxBytes] = 120u;
    tm->postm4_658[P658_WindowMs] = 120000u;
    tm->screen674[S674_Accepts] = 1u;
    tm->screen674[S674_StopReason] = 1u; /* WINDOW_STOP_CLEAN */
    tm->screen674[S674_StateAt10s] = 4u; /* VIDEO_CANDIDATE */
    tm->screen674[S674_RxBytes] = 10000u;
    tm->screen674[S674_CompleteWireBytes] = 10000u;
    tm->screen674[S674_VideoCandMsgs] = 5u;
    tm->screen674[S674_TimeFlags] = 1u | 2u | 4u | 16u | 32u | 64u;
    tm->screen674[S674_AcceptMs] = 9000u;
    tm->screen674[S674_FirstRxRelMs] = 1000u;
    tm->screen674[S674_LastRxRelMs] = 15000u;
    tm->screen674[S674_FirstCandRelMs] = 1000u;
    tm->screen674[S674_StopRelMs] = 20000u;
    tm->timeline675[T675_Flags] = (1u<<0)|(1u<<1)|(1u<<2)|(1u<<4)|(1u<<5)|(1u<<6)|(1u<<7)|(1u<<8)|(1u<<10)|(1u<<11);
    tm->timeline675[T675_Setup1Ms] = 5000u;
    tm->timeline675[T675_RecordMs] = 6000u;
    tm->timeline675[T675_Setup2Ms] = 8500u;
    tm->timeline675[T675_ScrAcceptMs] = 9000u;
    tm->timeline675[T675_ScrFirstCandMs] = 10000u;
    tm->timeline675[T675_ScrLastCandMs] = 24000u;
    tm->timeline675[T675_ScrLastRxMs] = 24000u;
    tm->timeline675[T675_ScrStopMs] = 29000u;
    tm->timeline675[T675_ScrMaxRxGapMs] = 3500u;
    tm->timeline675[T675_UsbInDoneCount] = 10u;
    tm->timeline675[T675_UsbInDataCount] = 10u;
    tm->timeline675[T675_UsbLastInDoneMs] = 28000u;
    tm->timeline675[T675_UsbLastInDataMs] = 28000u;
    tm->screen676[0] = 31u; tm->screen676[1] = 1u; tm->screen676[2] = 1u; tm->screen676[3] = 1u;
    tm->screen676[4] = 100u; tm->screen676[5] = 31u; tm->screen676[6] = 4u;
    tm->screen676[7] = 1u; tm->screen676[8] = 1u; tm->screen676[9] = 20u; tm->screen676[10] = 4u;
    tm->screen676[11] = 5u; tm->screen676[14] = 9360u; tm->screen676[15] = 3000u;
    tm->screen676[16] = 5u; tm->screen676[18] = 1u; tm->screen676[19] = 4u;
    tm->cmd678[0] = 3u; tm->cmd678[1] = 2u; tm->cmd678[3] = 1u; tm->cmd678[7] = 1u;
    tm->net680[0] = 31u; tm->net680[1] = 10u; tm->net680[7] = 59650u; tm->net680[8] = 5u; tm->net680[9] = 1u;
    vid680.flags = 383u; vid680.ringOk = 1u; vid680.pushed = 5u; vid680.hwInit = 1u; vid680.hdrOk = 1u;
    vid680.width = 800u; vid680.height = 480u; vid680.decOk = 5u; vid680.renOk = 5u; vid680.fbRenOk = 5u;
    vid680.maxDecMs = 400u; vid680.maxRenMs = 15u;
    g_ring_storage.magic = VID680_MAGIC;
    g_ring_storage.input681.magic = T681_MAGIC;
    M681(&g_ring_storage.input681, WinDown) = 3u;
    M681(&g_ring_storage.input681, WinMove) = 10u;
    M681(&g_ring_storage.input681, WinUp) = 3u;
    M681(&g_ring_storage.input681, Down) = 1u;
    M681(&g_ring_storage.input681, Move) = 10u;
    M681(&g_ring_storage.input681, Up) = 1u;
    M681(&g_ring_storage.input681, Ask) = 1u;
    M681(&g_ring_storage.input681, Confirm) = 1u;
    M681(&g_ring_storage.input681, EnDown) = 1u;
    M681(&g_ring_storage.input681, EnMove) = 2u;
    M681(&g_ring_storage.input681, EnUp) = 1u;
    M681(&g_ring_storage.input681, Merged) = 8u;
    M681(&g_ring_storage.input681, Peak) = 2u;
    M681(&g_ring_storage.input681, ReadyCount) = 1u;
    M681(&g_ring_storage.input681, Taken) = 4u;
    M681(&g_ring_storage.input681, TxDown) = 1u;
    M681(&g_ring_storage.input681, TxMove) = 2u;
    M681(&g_ring_storage.input681, TxUp) = 1u;
    M681(&g_ring_storage.input681, OutputOk) = 4u;
    M681(&g_ring_storage.input681, ReadyAt) = 9500u;
    M681(&g_ring_storage.input681, FrameAt) = 12000u;
    M681(&g_ring_storage.input681, InputAt) = 15000u;
    M681(&g_ring_storage.input681, WriteAt) = 15020u;
    M681(&g_ring_storage.input681, GotAt) = 15200u;
    M681(&g_ring_storage.input681, ShownAt) = 15500u;
    M681(&g_ring_storage.input681, LastRenderAt) = 24000u;
    M681(&g_ring_storage.input681, BeforeBytes) = 6000u;
    M681(&g_ring_storage.input681, AfterBytes) = 4000u;
    M681(&g_ring_storage.input681, BeforeFrames) = 3u;
    M681(&g_ring_storage.input681, AfterFrames) = 2u;
    M681(&g_ring_storage.input681, BeforeRender) = 3u;
    M681(&g_ring_storage.input681, AfterRender) = 2u;
    M681(&g_ring_storage.input681, DecN) = 5u;
    M681(&g_ring_storage.input681, DecSum) = 1800u;
    M681(&g_ring_storage.input681, RenN) = 5u;
    M681(&g_ring_storage.input681, RenSum) = 60u;
    M681(&g_ring_storage.input681, BarPaint) = 2u;
    vid680.ring = &g_ring_storage;
    /* Populate inputResult681 & report directly via real report20 + retry */
    put(0xfeff);
    add(L"CEProbe 6.81 / 05AC:12A8 / cfg6 NCM 3/4 single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
    add(L"Launcher exited; drive marker OK\r\n");
    field(L"localUsbCount=", 1u); add(L"\r\n");
    ui681_finish();
    add(L"Finish=secondCallback armed=1 elapsedMs=140000\r\n");
    field(L"complete=", 1u); field(L" step=", 0u); field(L" status=", VALID12);
    field(L" apiBytes=", 0u); field(L" deviceBytes=", 0u); field(L" configBytes=", 0u); add(L"\r\n");
    field(L"configs=", 6u); field(L" deviceClass=", 0u); field(L" active=", 6u);
    field(L" interfaces=", 4u); field(L" totalBytes=", 0u); add(L"\r\n");
    field(L"scan=", 1u); field(L" op=", 0u); field(L" index=", 0u);
    field(L" bytes=", 0u); field(L" usbError=", 0u); field(L" osError=", 0u);
    field(L" ioCleanup=", 0u); add(L"\r\n");
    U cursor = len;
    useCompact681 = force_compact ? 1u : 0u;
    report20();
    useCompact681 = 0u;
    if (len > LIMIT - 512u) {
        len = cursor;
        useCompact681 = 1u;
        report20();
        useCompact681 = 0u;
    }
    phase = RETURN_DISK;
    video_click(g_mock_win_h, 10u + RETURN_DISK);
    return g_saved_bytes;
}
#endif
'''


# ---------------------------------------------------------------------------
# Harness 3: verbatim vid680.h (-DNEXT681) + edge264
# ---------------------------------------------------------------------------
VID681_HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef unsigned int U;
typedef unsigned short W;
typedef unsigned char B;
typedef __WCHAR_TYPE__ C;
#define BAD 0xffffffffu
#define NEXT681 1

#define HEAP_CAP (16u * 1024u * 1024u)
static B g_heap[HEAP_CAP] __attribute__((aligned(64)));
static struct { U off, len, used; } g_allocs[256];
static U g_heap_off = 0, g_alloc_cnt = 0, g_free_cnt = 0, g_alloc_live = 0;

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
            if (flags & 0x40u) memset(p, 0, sz);
            g_alloc_cnt++; g_alloc_live++;
            return p;
        }
    }
    return 0;
}
void *LocalFree(void *ptr) {
    if (!ptr) return 0;
    U off = (U)((B *)ptr - g_heap);
    for (U i = 0; i < 256u; i++) {
        if (g_allocs[i].used && g_allocs[i].off == off) {
            memset(ptr, 0, g_allocs[i].len);
            g_allocs[i].used = 0u;
            g_free_cnt++; g_alloc_live--;
            return 0;
        }
    }
    return ptr;
}
unsigned InterlockedCompareExchange(volatile unsigned *p, unsigned ex, unsigned cmp) {
    unsigned old = *p;
    if (old == cmp) *p = ex;
    return old;
}

static U g_tick = 1000u;
static U g_last_dst_w = 0u, g_last_dst_h = 0u, g_last_dst_x = 9u, g_last_dst_y = 9u;
static B g_mock_vr[16];
typedef struct { U tag; void *base; } MockFbSurf;
static MockFbSurf g_fb_surf;
static B g_fb_dst[960 * 480 * 3 / 2];

static int wstr_eq(const C *a, const C *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void field(const C *s, U n) { (void)s; (void)n; }
static void add(const C *s) { (void)s; }
U GetTickCount(void) { g_tick += 5u; return g_tick; }

#include "net633/vid680_ring.h"
static VidRing680 g_ring_storage;

static U CreateFileMappingW(U a, void *b, U c, U d, U e, const C *name) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    return wstr_eq(name, VID680_MAP) ? 0x1001u : 0u;
}
static void *MapViewOfFile(U h, U a, U b, U c, U d) { (void)a; (void)b; (void)c; (void)d; return h == 0x1001u ? &g_ring_storage : 0; }
static U UnmapViewOfFile(void *p) { (void)p; return 1u; }
static U CloseHandle(U h) { (void)h; return 1u; }

typedef struct { int l, t, r, b; } MockRect;
static int mock_cvr_create(void **out, U hwnd) { (void)hwnd; *out = g_mock_vr; return 0; }
static void mock_cvr_delete(void *vr) { (void)vr; }
static int mock_cvr_setfmt(void *vr, U fmt, U w, U h, const MockRect *src, U *y, U *uv) {
    (void)vr; (void)fmt; (void)w; (void)h; (void)src; (void)y; (void)uv; return 0;
}
static int mock_cvr_setdisp(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
static int mock_cvr_setdst(void *vr, U x, U y, U w, U h) {
    (void)vr; g_last_dst_x = x; g_last_dst_y = y; g_last_dst_w = w; g_last_dst_h = h; return 0;
}
static int mock_cvr_setlayer(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
static int mock_cvr_wait(void *vr) { (void)vr; return 0; }
static int mock_cvr_create_surf(void *vr, void **out, U count) {
    (void)vr; (void)count; g_fb_surf.tag = 0x12345678u; g_fb_surf.base = g_fb_dst; *out = &g_fb_surf; return 0;
}
static int mock_cvr_destroy_surf(void *vr, void *surf) { (void)vr; (void)surf; return 0; }
static int mock_cvr_lock_surf(void *vr, void *surf) { (void)vr; (void)surf; return 0; }
static int mock_cvr_unlock_surf(void *vr, void *surf) { (void)vr; (void)surf; return 0; }
static int mock_cvr_render(void *vr, void *surf, U flags) { (void)vr; (void)surf; (void)flags; return 0; }

static U mock_LoadLibraryW(const C *path) {
    return wstr_eq(path, L"\\StaticStore\\I9\\BHVidRenderer.dll") ? 0x2001u : 0u;
}
static U mock_FreeLibrary(U h) { (void)h; return 1u; }
static void *find(const C *name) {
    if (wstr_eq(name, L"LoadLibraryW")) return (void *)mock_LoadLibraryW;
    if (wstr_eq(name, L"FreeLibrary")) return (void *)mock_FreeLibrary;
    return 0;
}
static void *GetProcAddressW(U h, const C *name) {
    if (h != 0x2001u) return 0;
    if (wstr_eq(name, L"CVR_CreateVideoRender")) return (void *)mock_cvr_create;
    if (wstr_eq(name, L"CVR_DeleteVideoRender")) return (void *)mock_cvr_delete;
    if (wstr_eq(name, L"CVR_SetVideoFormat")) return (void *)mock_cvr_setfmt;
    if (wstr_eq(name, L"CVR_SetDisplayMode")) return (void *)mock_cvr_setdisp;
    if (wstr_eq(name, L"CVR_SetDstRect")) return (void *)mock_cvr_setdst;
    if (wstr_eq(name, L"CVR_SetRenderLayer")) return (void *)mock_cvr_setlayer;
    if (wstr_eq(name, L"CVR_WaitComplete")) return (void *)mock_cvr_wait;
    if (wstr_eq(name, L"CVR_CreateSurface")) return (void *)mock_cvr_create_surf;
    if (wstr_eq(name, L"CVR_DestroySurface")) return (void *)mock_cvr_destroy_surf;
    if (wstr_eq(name, L"CVR_LockSurface")) return (void *)mock_cvr_lock_surf;
    if (wstr_eq(name, L"CVR_UnlockSurface")) return (void *)mock_cvr_unlock_surf;
    if (wstr_eq(name, L"CVR_Render")) return (void *)mock_cvr_render;
    return 0;
}

#include "driver/iphone/vid680.h"

static B g_in_buf[262144];
unsigned h_init(void) {
    memset(&vid680, 0, sizeof(vid680));
    memset(&g_ring_storage, 0, sizeof(g_ring_storage));
    memset(g_fb_dst, 0xAA, sizeof(g_fb_dst));
    g_tick = 1000u;
    vid681Origin = 1000u;
    if (!vid680_open_ring()) return 0u;
    g_ring_storage.input681.origin = 1000u;
    g_ring_storage.input681.epoch = 1u;
    g_ring_storage.input681.magic = T681_MAGIC;
    return 1u;
}
unsigned h_in_ptr(void) { return (unsigned)(uintptr_t)g_in_buf; }
unsigned h_fb_ptr(void) { return (unsigned)(uintptr_t)g_fb_dst; }
unsigned h_push(unsigned len, unsigned is_idr, unsigned post_write_at) {
    if (post_write_at) {
        U elapsed = g_tick - g_ring_storage.input681.origin;
        M681(&g_ring_storage.input681, WriteAt) = elapsed ? elapsed : 1u;
    }
    return vid680_push_avcc(&g_ring_storage, g_in_buf, len, 4u, is_idr);
}
unsigned h_poll(void) { vid680_poll(0x5555u); return vid680.decOk; }
unsigned h_teardown(void) { vid680_teardown(); return g_alloc_live; }
unsigned h_stat(unsigned idx) {
    switch (idx) {
        case 0: return vid680.decOk;
        case 1: return vid680.decErr;
        case 2: return vid680.renOk;
        case 3: return vid680.renErr;
        case 4: return g_last_dst_x;
        case 5: return g_last_dst_y;
        case 6: return g_last_dst_w;
        case 7: return g_last_dst_h;
        case 8: return vid680.flags;
        case 9: return g_alloc_live;
        case 10: return g_alloc_cnt;
        case 11: return g_free_cnt;
        case 12: {
            U nz = 0;
            const B *p = (const B *)&g_ring_storage.input681;
            for (U i = 0; i < sizeof(Touch681); i++) if (p[i]) nz++;
            return nz;
        }
        case 13: return (unsigned)vid680_active();
        case 14: vid680_report(); return 1u;
        default: return 0xffffffffu;
    }
}
unsigned h_v(unsigned idx) { return idx < I681_COUNT ? g_ring_storage.input681.v[idx] : 0xffffffffu; }
'''


def _link_arm(obj_list, elf_path, entry_sym, text_addr="0x00100000"):
    keep = set()
    for o in obj_list:
        with open(o, "rb") as f:
            ef = ELFFile(f)
            for sec in ef.iter_sections():
                if sec.name == ".symtab":
                    for sym in sec.iter_symbols():
                        if sym.name.startswith("h_") and sym["st_info"]["bind"] != "STB_LOCAL":
                            keep.add(sym.name)
    u_flags = [f"-u{s}" for s in sorted(keep)]
    subprocess.run(
        [str(build.zig), "ld.lld", f"-Ttext={text_addr}", "--gc-sections",
         "-e", entry_sym, *u_flags, *[str(o) for o in obj_list], "-o", str(elf_path)],
        check=True,
    )


def _build_net_elf(libc_obj):
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="ut681_net_"))
    lib = ROOT / ".build/bear46/bearssl-0.6"
    objs = []
    for f in (
        lib / "src/symcipher/chacha20_ct.c",
        lib / "src/symcipher/poly1305_ctmul32.c",
    ):
        o = td / (f.stem + ".o")
        build.compile_arm(f, o, "-O2", "-ffunction-sections", "-fdata-sections",
                          "-I", str(ROOT / "net633"), "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objs.append(o)
    c_path = td / "net_ut.c"
    c_path.write_text(NET_HARNESS_C, encoding="utf-8")
    obj = td / "net_ut.o"
    build.compile_arm(c_path, obj, "-O2", "-ffunction-sections", "-fdata-sections",
                      "-I", str(ROOT), "-I", str(ROOT / "net633"), "-I", str(lib / "inc"))
    objs.append(obj)
    elf = td / "net_ut.elf"
    _link_arm([*objs, libc_obj], elf, "h_reset_all")
    return elf


def _build_swap_elf(is_681, edge_objs, libc_obj):
    import build_pair46
    prefix = "ut681_swap_" if is_681 else "ut680_swap_"
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix=prefix))
    inc = td / "inc"
    inc.mkdir()
    obs_name = "observer681" if is_681 else "observer680"
    (inc / f"{obs_name}.h").write_text(f"static const unsigned char {obs_name}[16] = {{0}};\n", encoding="ascii")
    c_path = td / "swap_ut.c"
    c_path.write_text(SWAP_HARNESS_C, encoding="utf-8")
    obj = td / "swap_ut.o"
    build.compile_arm(
        c_path, obj, "-DUSB_CHILD", *_base_media_flags(is_681=is_681), *build_pair46.inc_flags,
        "-I", str(ROOT), "-I", str(inc), "-I", str(ROOT / ".tools/edge264"),
        "-I", str(ROOT / "driver/iphone/edge264_wince"),
    )
    m_path = td / "mocks.c"
    m_path.write_text(SWAP_MOCKS_C, encoding="utf-8")
    mobj = td / "mocks.o"
    build.compile_arm(
        m_path, mobj, "-I", str(ROOT), "-I", str(ROOT / "driver/iphone/edge264_wince"),
    )
    elf = td / "swap_ut.elf"
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    _link_arm([obj, mobj, *edge_objs, *bear], elf, "h_init_ui")
    return elf


def _build_vid681_elf(edge_objs, libc_obj):
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="ut681_vid_"))
    c_path = td / "vid_ut.c"
    c_path.write_text(VID681_HARNESS_C, encoding="utf-8")
    obj = td / "vid_ut.o"
    build.compile_arm(
        c_path, obj, "-O2", "-ffunction-sections", "-fdata-sections",
        "-I", str(ROOT), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
    )
    elf = td / "vid_ut.elf"
    _link_arm([obj, *edge_objs, libc_obj], elf, "h_init")
    return elf


def _decrypt_ev_stream(wire, lens, key):
    aead = ChaCha20Poly1305(key)
    out = []
    pos = 0
    for idx, n in enumerate(lens):
        frame = wire[pos:pos + n]
        pos += n
        assert len(frame) >= 18
        aad = frame[:2]
        plen = struct.unpack("<H", aad)[0]
        assert plen + 18 == len(frame)
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", idx)
        plain = aead.decrypt(nonce, frame[2:], aad)
        hdr, body = plain.split(b"\r\n\r\n", 1)
        out.append((hdr.decode("ascii"), plistlib.loads(body)))
    assert pos == len(wire)
    return out


class TestSD681(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.edge_stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="ut681_e264_"))
        cls.edge_objs = _ensure_edge264_objs(cls.edge_stage)
        cls.libc_obj = _build_libc_stub()
        cls.net_elf = _build_net_elf(cls.libc_obj)
        cls.swap680_elf = _build_swap_elf(False, cls.edge_objs, cls.libc_obj)
        cls.swap681_elf = _build_swap_elf(True, cls.edge_objs, cls.libc_obj)
        cls.vid681_elf = _build_vid681_elf(cls.edge_objs, cls.libc_obj)
        cls.high_aus, cls.high_refs, _ = _make_high_l31_sample(800, 480, 5)

    def _i681_map(self, elf, fn="h_ui681_v"):
        names = [n for _, row in report681._I681_ROWS for n in row]
        return {n: elf.call(fn, i) for i, n in enumerate(names)}

    def test_01_hid_bplist_and_descriptor_schema(self):
        info_bytes = _load_c_byte_array(ROOT / "net633/info669_bplist.h", "info669_bplist")
        info = plistlib.loads(info_bytes)
        self.assertEqual(len(info["displays"]), 1)
        disp = info["displays"][0]
        self.assertEqual(disp["uuid"], "e5f7a68d-7b0f-4305-984b-974f677a150b")
        self.assertEqual((disp["widthPixels"], disp["heightPixels"]), (800, 480))

        self.assertEqual(len(info["hidDevices"]), 1)
        hid = info["hidDevices"][0]
        self.assertEqual(hid["uuid"], "2a2a2a2a")
        self.assertEqual(hid["displayUUID"], disp["uuid"])
        desc = hid["hidDescriptor"]
        self.assertEqual(len(desc), 109)
        items = _parse_hid_descriptor(desc)
        maxes = [v for t, tag, _, v in items if t == 1 and tag == 2 and v > 1]
        self.assertEqual(maxes, [800, 480, 800, 480])

        body = _load_c_byte_array(ROOT / "net633/touch681_body.h", "hid681_body")
        obj = plistlib.loads(body)
        self.assertEqual(obj, {
            "type": "hidSendReport",
            "uuid": "2a2a2a2a",
            "hidReport": b"\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00",
        })
        self.assertEqual(body.index(obj["hidReport"]), 59)

        arm = ArmElf(self.net_elf)
        ptr = arm.call("h_plain_ptr")
        for seq, ((kind, expect_tip), (x, y)) in enumerate((
            ((1, 1), (0, 0)),
            ((2, 1), (400, 240)),
            ((3, 0), (799, 479)),
            ((4, 0), (123, 456)),
        ), start=1):
            plen = arm.call("h_plain", seq, kind, x, y)
            raw = arm.read_bytes(ptr, plen)
            hdr_raw, payload = raw.split(b"\r\n\r\n", 1)
            hdr = hdr_raw.decode("ascii")
            self.assertIn("POST /command RTSP/1.0\r\n", hdr)
            self.assertIn(f"Content-Length: {len(body)}\r\n", hdr)
            self.assertTrue(hdr.endswith(f"CSeq: {seq}"))
            decoded = plistlib.loads(payload)
            self.assertEqual(decoded["type"], "hidSendReport")
            self.assertEqual(decoded["uuid"], "2a2a2a2a")
            rep = decoded["hidReport"]
            self.assertEqual(len(rep), 12)
            self.assertEqual(rep[0], 0)
            self.assertEqual(rep[1], expect_tip)
            self.assertEqual(struct.unpack_from("<HH", rep, 2), (x, y))
            self.assertEqual(rep[6:], b"\x01\x00\x00\x00\x00\x00")

    def test_02_real_arm_ui_dispatch_and_visible_exit(self):
        def lp(x, y):
            return (x & 0xffff) | ((y & 0xffff) << 16)

        # A. Reproduce 6.80 mis-stop bug on verbatim 6.80 probe/swap.c
        old = ArmElf(self.swap680_elf)
        old.call("h_init_ui", 1, 20000)
        old.call("h_msg", 0x201, 1, lp(400, 240))
        old.call("h_msg", 0x202, 0, lp(400, 240))
        self.assertEqual(old.call("h_get_state", 0), 0, "6.80 center tap must not stop")
        old.call("h_msg", 0x201, 1, lp(400, 430))
        old.call("h_msg", 0x202, 0, lp(400, 430))
        self.assertEqual(old.call("h_get_state", 0), 1, "6.80 (400,430) must reproduce accidental stop")
        self.assertEqual(old.call("h_get_state", 11), 1, "6.80 stopSource must be button")

        # B. Verify 6.81 CVR rect (0,0,0.9f,0.9f) and fail-closed checks
        ui = ArmElf(self.swap681_elf)
        ui.call("h_init_ui", 1, 20000)
        self.assertEqual(ui.call("h_setup_vr", 800, 480), 1)
        self.assertEqual(
            (ui.call("h_get_state", 6), ui.call("h_get_state", 7),
             ui.call("h_get_state", 8), ui.call("h_get_state", 9)),
            (0, 0, 0x3f666666, 0x3f666666),
        )
        self.assertEqual(ui.call("h_setup_vr", 640, 480), 0)
        self.assertEqual(ui.call("h_get_state", 10), 681)
        ui.call("h_set_cvr_rc", 1)
        self.assertEqual(ui.call("h_setup_vr", 800, 480), 0)
        self.assertEqual(self._i681_map(ui)["RectErr"], 2)
        ui.call("h_set_cvr_rc", 0)

        # C. Boundary & old-key9 pixels: zero accidental stop, zero Hidden hits
        ui.call("h_init_ui", 1, 20000)
        old_boundaries = [(x, y) for x in (39, 40, 759, 760) for y in (401, 402, 468, 469)]
        for px, py in old_boundaries + [(400, 430), (0, 0), (719, 0), (0, 431), (719, 431), (360, 216)]:
            ui.call("h_msg", 0x201, 1, lp(px, py))
            ui.call("h_msg", 0x202, 0, lp(px, py))
            self.assertEqual(ui.call("h_get_state", 0), 0, f"unexpected stop at ({px},{py})")
        st = self._i681_map(ui)
        self.assertEqual(st["Hidden"], 0)
        self.assertEqual(st["Confirm"], 0)
        # Points outside the visible exit strip must never touch exit controls
        ui.call("h_init_ui", 1, 20000)
        for px, py in old_boundaries + [(400, 430), (0, 0), (719, 0), (0, 431), (719, 431), (360, 216)]:
            if px >= 600 and py >= 432:
                continue
            ui.call("h_msg", 0x201, 1, lp(px, py))
            ui.call("h_msg", 0x202, 0, lp(px, py))
            self.assertEqual(ui.call("h_get_state", 0), 0, f"unexpected stop at ({px},{py})")
        st = self._i681_map(ui)
        self.assertEqual((st["Hidden"], st["Ask"], st["Back"], st["Confirm"]), (0, 0, 0, 0))
        # Old bottom-right pixels (759,468)/(759,469) now map to visible exit + cancel
        ui.call("h_msg", 0x201, 1, lp(759, 468))
        ui.call("h_msg", 0x202, 0, lp(759, 468))
        self.assertEqual(ui.call("h_get_state", 14), 1)
        ui.call("h_msg", 0x201, 1, lp(759, 469))
        ui.call("h_msg", 0x202, 0, lp(759, 469))
        self.assertEqual(ui.call("h_get_state", 14), 0)
        st = self._i681_map(ui)
        self.assertEqual((st["Hidden"], st["Ask"], st["Back"]), (0, 1, 1))

        # Check exact coordinate scaling for corners & center
        ui.call("h_init_ui", 1, 20000)
        expected_scaled = [
            ((0, 0), (0, 0)),
            ((719, 0), (799, 0)),
            ((0, 431), (0, 479)),
            ((719, 431), (799, 479)),
            ((360, 216), (400, 240)),
        ]
        for (px, py), (ex, ey) in expected_scaled:
            ui.call("h_msg", 0x201, 1, lp(px, py))
            ui.call("h_msg", 0x202, 0, lp(px, py))
        wr = ui.call("h_get_state", 18)
        self.assertEqual(wr, len(expected_scaled) * 2)
        for idx, (_, (ex, ey)) in enumerate(expected_scaled):
            d_code = ui.call("h_q_slot", idx * 2, 0)
            u_code = ui.call("h_q_slot", idx * 2 + 1, 0)
            self.assertEqual((d_code >> 24, (d_code >> 10) & 1023, d_code & 1023), (1, ex, ey))
            self.assertEqual((u_code >> 24, (u_code >> 10) & 1023, u_code & 1023), (3, ex, ey))

        # Right strip & bottom non-button area -> Outside
        ui.call("h_init_ui", 1, 20000)
        for px, py in ((720, 200), (799, 431), (300, 450), (599, 432)):
            ui.call("h_msg", 0x201, 1, lp(px, py))
            ui.call("h_msg", 0x202, 0, lp(px, py))
        st = self._i681_map(ui)
        self.assertEqual(st["Outside"], 4)
        self.assertEqual(st["Down"], 0)
        self.assertEqual(st["Ask"], 0)

        # D. MOVE without DOWN ignored; negative/overflow drag stays PHONE and clamps
        ui.call("h_init_ui", 1, 20000)
        ui.call("h_msg", 0x200, 0, lp(100, 100))
        self.assertEqual(ui.call("h_get_state", 18), 0)
        ui.call("h_msg", 0x201, 1, lp(100, 100))
        ui.call("h_msg", 0x200, 1, lp(-20, -10))
        ui.call("h_msg", 0x200, 1, lp(900, 600))
        ui.call("h_msg", 0x202, 0, lp(900, 600))
        self.assertEqual(ui.call("h_get_state", 0), 0)
        c_mv = ui.call("h_q_slot", 1, 0)
        c_up = ui.call("h_q_slot", 2, 0)
        self.assertEqual((c_mv >> 24, (c_mv >> 10) & 1023, c_mv & 1023), (2, 799, 479))
        self.assertEqual((c_up >> 24, (c_up >> 10) & 1023, c_up & 1023), (3, 799, 479))

        # E. Cross-region drag on exit button -> G681_IGNORE, does NOT ask exit
        ui.call("h_init_ui", 1, 20000)
        ui.call("h_msg", 0x201, 1, lp(700, 450))
        ui.call("h_msg", 0x200, 1, lp(500, 450))
        ui.call("h_msg", 0x202, 0, lp(700, 450))
        self.assertEqual(self._i681_map(ui)["Ask"], 0)
        self.assertEqual(ui.call("h_get_state", 14), 0)

        # F. Held finger on legacy wait-screen stop across first-frame transition
        ui.call("h_init_ui", 0, 20000)
        ui.call("h_msg_queued", 0x201, 1, lp(400, 430), 20000)
        self.assertEqual(ui.call("h_get_state", 1), 9)  # legacy pressed=9
        ui.call("h_set_tick", 20050)
        ui.call("h_set_vid_active", 1)
        ui.call("h_msg", 0x113, 3, 0)  # ui681_poll activates video & cuts old gesture
        self.assertEqual(ui.call("h_get_state", 1), 0)
        self.assertEqual(ui.call("h_get_state", 13), 1)
        # Subsequent UP from pre-cut DOWN is swallowed as Stale
        ui.call("h_msg_queued", 0x202, 0, lp(400, 430), 20040)
        self.assertEqual(ui.call("h_get_state", 0), 0)
        st = self._i681_map(ui)
        self.assertEqual(st["Hidden"], 0)
        self.assertEqual(st["Stale"], 1)
        self.assertEqual(st["Up"], 0)

        # G. Focus/capture loss & re-entrant WM_CAPTURECHANGED: CANCEL queued before ReleaseCapture
        ui.call("h_init_ui", 1, 20000)
        ui.call("h_set_reenter", 1)
        ui.call("h_msg", 0x201, 1, lp(200, 200))
        self.assertEqual(ui.call("h_get_state", 4), 0x5555)
        ui.call("h_msg", 8, 0, 0)  # WM_KILLFOCUS
        self.assertEqual(ui.call("h_get_state", 4), 0)
        self.assertEqual(ui.call("h_get_state", 15), 0)
        self.assertEqual(ui.call("h_get_state", 18), 2)
        self.assertEqual(ui.call("h_q_slot", 1, 0) >> 24, 4)  # T681_CANCEL
        # Duplicate UP & CANCEL after release must be idempotent
        ui.call("h_msg", 0x202, 0, lp(200, 200))
        ui.call("h_msg", 0x1f, 0, 0)  # WM_CANCELMODE
        ui.call("h_msg", 0x215, 0, 0)  # WM_CAPTURECHANGED
        self.assertEqual(ui.call("h_get_state", 18), 2)
        # Re-establish focus and test WM_SHOWWINDOW(0), WM_ACTIVATE(0), WM_CAPTURECHANGED
        ui.call("h_msg", 7, 0, 0)  # WM_SETFOCUS
        for cancel_msg, cw in ((0x1f, 0), (0x215, 0), (24, 0), (6, 0)):
            ui.call("h_msg", 7, 0, 0)
            before_wr = ui.call("h_get_state", 18)
            ui.call("h_msg", 0x201, 1, lp(200, 200))
            ui.call("h_msg", cancel_msg, cw, 0)
            self.assertEqual(ui.call("h_get_state", 18), before_wr + 2, f"cancel_msg={cancel_msg}")
            self.assertEqual(ui.call("h_q_slot", before_wr + 1, 0) >> 24, 4)

        # H. Two-step visible exit: Ask -> video tap ignored -> Back -> Ask -> Confirm
        ui.call("h_init_ui", 1, 20000)
        ui.call("h_msg", 0x201, 1, lp(600, 432))
        ui.call("h_msg", 0x202, 0, lp(799, 479))
        self.assertEqual(ui.call("h_get_state", 14), 1)
        self.assertEqual(ui.call("h_get_state", 0), 0)
        # Video tap while confirm overlay open -> Outside, never sent to phone
        ui.call("h_msg", 0x201, 1, lp(300, 200))
        ui.call("h_msg", 0x202, 0, lp(300, 200))
        self.assertEqual(self._i681_map(ui)["Outside"], 1)
        self.assertEqual(self._i681_map(ui)["Down"], 0)
        # Cancel confirm
        ui.call("h_msg", 0x201, 1, lp(700, 450))
        ui.call("h_msg", 0x202, 0, lp(700, 450))
        self.assertEqual(ui.call("h_get_state", 14), 0)
        self.assertEqual(ui.call("h_get_state", 0), 0)
        # Re-open confirm and confirm exit
        ui.call("h_msg", 0x201, 1, lp(700, 450))
        ui.call("h_msg", 0x202, 0, lp(700, 450))
        ui.call("h_msg", 0x201, 1, lp(100, 450))
        ui.call("h_msg", 0x202, 0, lp(100, 450))
        self.assertEqual(ui.call("h_get_state", 0), 1)
        self.assertEqual(ui.call("h_get_state", 11), 1)
        st = self._i681_map(ui)
        self.assertEqual((st["Ask"], st["Back"], st["Confirm"], st["Hidden"]), (2, 1, 1, 0))

        # I. Wait-screen stop, WM_CLOSE, and VK_ESCAPE still work
        for mode in ("wait_btn", "close", "esc"):
            ui.call("h_init_ui", 0 if mode == "wait_btn" else 1, 20000)
            if mode == "wait_btn":
                ui.call("h_msg", 0x201, 1, lp(400, 430))
                ui.call("h_msg", 0x202, 0, lp(400, 430))
            elif mode == "close":
                ui.call("h_msg", 16, 0, 0)
            else:
                ui.call("h_msg", 0x100, 27, 0)
            self.assertEqual(ui.call("h_get_state", 0), 1, mode)

        # J. Stale queued clicks after finish12() cannot click RETURN_DISK Save
        ui.call("h_init_ui", 1, 25000)
        ui.call("h_finish")
        self.assertEqual(ui.call("h_get_state", 2), 2)  # RETURN_DISK
        ui.call("h_msg_queued", 0x201, 1, lp(400, 320), 24999)
        ui.call("h_msg_queued", 0x202, 0, lp(400, 320), 24999)
        self.assertEqual(ui.call("h_get_state", 12), 0, "stale queued click must not save")
        ui.call("h_set_tick", 25005)
        ui.call("h_msg_queued", 0x201, 1, lp(400, 320), 25005)
        ui.call("h_msg_queued", 0x202, 0, lp(400, 320), 25005)
        self.assertGreater(ui.call("h_get_state", 12), 0, "fresh click must save")

    def test_03_real_arm_touch_queue_and_slow_consumer_protocol(self):
        net = ArmElf(self.net_elf)
        key_ptr = net.call("h_key_ptr")

        # 1. 1 DOWN + 500 MOVE + 1 UP behind throttled consumer
        net.call("h_reset_all", 1000)
        net.call("h_pump", 1, 0)  # becomes ready (epoch 1)
        self.assertEqual(net.call("h_get_stat", 7), 1)
        net.call("h_set_tick", 1100)
        self.assertEqual(net.call("h_put", 1, 1, 50, 60), 1)
        # First pump sends DOWN; then stall sndbuf while 500 MOVEs arrive
        net.call("h_pump", 1, 0)
        net.call("h_set_net", 100, 0, 0, 0)
        for i in range(1, 501):
            net.call("h_set_tick", 1100 + i)
            self.assertEqual(net.call("h_put", 1, 2, 50 + (i % 700), 60 + (i % 400)), 1)
            if i % 10 == 0:
                net.call("h_pump", 1, 0)  # hits Busy
        net.call("h_set_tick", 1605)
        self.assertEqual(net.call("h_put", 1, 3, 50 + (500 % 700), 60 + (500 % 400)), 1)
        # Unstall and drain
        net.call("h_set_net", 4096, 0, 0, 0)
        for _ in range(10):
            net.call("h_pump", 1, 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual(v["EnDown"], 1)
        self.assertEqual(v["EnUp"], 1)
        self.assertGreaterEqual(v["Merged"], 490)
        self.assertEqual(net.call("h_get_stat", 9), 0, "wire must be released after UP")
        tx_total = v["TxDown"] + v["TxMove"] + v["TxUp"] + v["TxCancel"]
        self.assertEqual(v["OutputOk"] + v["OutErr"], tx_total)
        key = net.read_bytes(key_ptr, 32)
        n_frames = net.call("h_get_stat", 1)
        lens = struct.unpack(f"<{n_frames}I", net.read_bytes(net.call("h_tx_lens_ptr"), n_frames * 4))
        wire = net.read_bytes(net.call("h_tx_ptr"), net.call("h_get_stat", 0))
        msgs = _decrypt_ev_stream(wire, lens, key)
        self.assertEqual(len(msgs), tx_total)
        self.assertEqual(msgs[0][1]["hidReport"][1], 1)
        self.assertEqual(struct.unpack_from("<HH", msgs[0][1]["hidReport"], 2), (50, 60))
        self.assertEqual(msgs[-1][1]["hidReport"][1], 0)
        self.assertEqual(struct.unpack_from("<HH", msgs[-1][1]["hidReport"], 2), (50 + (500 % 700), 60 + (500 % 400)))

        # 2. Rapid consecutive taps (10 DOWN/UP cycles)
        net.call("h_reset_all", 1000)
        net.call("h_pump", 1, 0)
        for i in range(10):
            net.call("h_set_tick", 1010 + i * 2)
            self.assertEqual(net.call("h_put", 1, 1, 10 + i * 10, 20 + i * 5), 1)
            self.assertEqual(net.call("h_put", 1, 3, 10 + i * 10, 20 + i * 5), 1)
        for _ in range(30):
            net.call("h_pump", 1, 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["TxDown"], v["TxUp"], net.call("h_get_stat", 9)), (10, 10, 0))

        # 3. Queue full (T681_CAP=64): slot 63 rejects MOVE/DOWN, reserves room for UP/CANCEL
        net.call("h_reset_all", 1000)
        net.call("h_pump", 1, 0)
        for i in range(31):
            self.assertEqual(net.call("h_put", 1, 1, i, i), 1)
            self.assertEqual(net.call("h_put", 1, 3, i, i), 1)
        # 62 slots used -> add one DOWN (63rd slot)
        self.assertEqual(net.call("h_put", 1, 1, 100, 100), 1)
        self.assertEqual(net.call("h_put", 1, 2, 101, 101), 0)  # MoveDrop
        self.assertEqual(net.call("h_put", 1, 1, 102, 102), 0)  # Full
        self.assertEqual(net.call("h_put", 1, 3, 100, 100), 1)  # Reserved 64th slot accepts UP!
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["MoveDrop"], v["Full"], v["Peak"]), (1, 1, 64))

        # 4. Slow stall expiry (>2000 ms): stale MOVE expired, late UP still releases wire
        net.call("h_reset_all", 1000)
        net.call("h_pump", 1, 0)
        net.call("h_set_tick", 1050)
        net.call("h_put", 1, 1, 10, 10)
        net.call("h_pump", 1, 0)
        net.call("h_set_tick", 1060)
        net.call("h_put", 1, 2, 200, 200)
        net.call("h_set_tick", 1070)
        net.call("h_put", 1, 3, 200, 200)
        net.call("h_set_tick", 4000)  # >2000 ms stall
        net.call("h_pump", 1, 0)
        net.call("h_pump", 1, 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["Expired"], v["Discard"], v["TxMove"], v["TxUp"]), (1, 1, 0, 1))
        self.assertEqual(net.call("h_get_stat", 9), 0)

        # 5. NotReady, WriteErr abort, screen reconnect (same_event=1), event disconnect (same_event=0)
        net.call("h_reset_all", 1000)
        self.assertEqual(net.call("h_put", 1, 1, 10, 10), 0)
        self.assertEqual(self._i681_map(net, "h_get_v")["NotReady"], 1)

        net.call("h_pump", 1, 0)
        net.call("h_put", 1, 1, 50, 50)
        net.call("h_set_net", 4096, 0, -1, 0)
        net.call("h_pump", 1, 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual(v["WriteErr"], 1)
        self.assertEqual(net.call("h_get_stat", 4), 1, "tcp_abort expected on write err")
        self.assertEqual(net.call("h_get_stat", 5), 1, "tcp_err cleared")
        self.assertEqual(net.call("h_get_stat", 6), 0, "evPcb678 cleared")

        # Screen reconnect on same event socket -> emits CANCEL release, rejects old epoch
        net.call("h_reset_all", 1000)
        net.call("h_pump", 1, 0)
        net.call("h_put", 1, 1, 80, 90)
        net.call("h_pump", 1, 0)
        self.assertNotEqual(net.call("h_get_stat", 9), 0)
        new_ep = net.call("h_reset_touch", 1)
        self.assertEqual(new_ep, 2)
        self.assertEqual(net.call("h_get_stat", 10), 1, "release flag must be set")
        net.call("h_pump", 1, 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["TxCancel"], net.call("h_get_stat", 9)), (1, 0))
        net.call("h_pump", 1, 0)  # arm ready=2 after CANCEL release
        # Event disconnect while contact held -> ResetDown, no stale release on new event socket
        net.call("h_put", 2, 1, 100, 120)
        net.call("h_pump", 1, 0)
        net.call("h_reset_touch", 0)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["ResetDown"], net.call("h_get_stat", 10), net.call("h_get_stat", 9)), (1, 0, 0))
        # Time-split Rx stats
        net.call("h_reset_all", 1000)
        net.call("h_measure_rx", 1200, 2)
        net.call("h_pump", 1, 0)
        net.call("h_set_tick", 1050)
        net.call("h_put", 1, 1, 50, 50)
        net.call("h_pump", 1, 0)
        net.call("h_set_tick", 1200)
        net.call("h_measure_rx", 800, 1)
        v = self._i681_map(net, "h_get_v")
        self.assertEqual((v["BeforeBytes"], v["AfterBytes"], v["BeforeFrames"], v["AfterFrames"]), (1200, 800, 2, 1))
        self.assertGreaterEqual(v["GotAt"], v["WriteAt"])

    def test_04_vid681_single_slot_poll_and_cost_accounting(self):
        vid = ArmElf(self.vid681_elf)
        self.assertEqual(vid.call("h_init"), 1)
        in_ptr = vid.call("h_in_ptr")
        fb_ptr = vid.call("h_fb_ptr")

        # Push ALL 5 High@L3.1 frames at once (cold-start backlog)
        for idx, au in enumerate(self.high_aus):
            avcc = _annexb_to_avcc(au)
            vid.write_bytes(in_ptr, avcc)
            post_at = 2500 if idx == 3 else 0
            self.assertEqual(vid.call("h_push", len(avcc), 1 if idx == 0 else 0, post_at), len(avcc))

        w, h = 800, 480
        y_sz, u_sz = w * h, (w // 2) * (h // 2)
        counts = []
        for idx, (ref_y, ref_u, ref_v) in enumerate(self.high_refs):
            counts.append(vid.call("h_poll"))
            fb = vid.read_bytes(fb_ptr, y_sz + u_sz * 2)
            self.assertEqual(int(np.max(np.abs(np.frombuffer(fb[:y_sz], np.uint8).reshape(h, w).astype(np.int16) - ref_y.astype(np.int16)))), 0)
            self.assertEqual(int(np.max(np.abs(np.frombuffer(fb[y_sz:y_sz + u_sz], np.uint8).reshape(h // 2, w // 2).astype(np.int16) - ref_u.astype(np.int16)))), 0)
            self.assertEqual(int(np.max(np.abs(np.frombuffer(fb[y_sz + u_sz:], np.uint8).reshape(h // 2, w // 2).astype(np.int16) - ref_v.astype(np.int16)))), 0)

        self.assertEqual(counts, [1, 2, 3, 4, 5], f"6.81 must decode 1 slot/poll, got {counts}")
        self.assertEqual((vid.call("h_stat", 4), vid.call("h_stat", 5),
                          vid.call("h_stat", 6), vid.call("h_stat", 7)),
                         (0, 0, 0x3f666666, 0x3f666666))
        v = self._i681_map(vid, "h_v")
        self.assertEqual((v["BeforeRender"], v["AfterRender"]), (3, 2))
        self.assertGreaterEqual(v["DecN"], 5)
        self.assertEqual(v["RenN"], 5)
        self.assertGreater(v["WriteAt"], 0)
        self.assertGreaterEqual(v["ShownAt"], v["WriteAt"])
        self.assertEqual(vid.call("h_teardown"), 0, "heap leak")
        self.assertEqual(vid.call("h_stat", 12), 0, "input681 not wiped on teardown")

    def test_05_real_arm_worst_case_report_capacity_and_lossless_roundtrip(self):
        rep = ArmElf(self.swap681_elf)
        ptr = rep.call("h_report_ptr")

        # A. Exact record-for-record lossless compact round-trip on ARM
        n_plain = rep.call("h_emit_report_mode", 0, 0)
        plain_text = rep.read_bytes(ptr, n_plain * 2).decode("utf-16le")
        n_comp = rep.call("h_emit_report_mode", 0, 1)
        comp_text = rep.read_bytes(ptr, n_comp * 2).decode("utf-16le")
        for tok in pair_check.FORBIDDEN:
            self.assertNotIn(tok, comp_text, f"compact trace collided with FORBIDDEN token {tok!r}")
        expanded, is_comp = report681.expand_compact_traces(comp_text.splitlines())
        self.assertTrue(is_comp)
        self.assertEqual(expanded, plain_text.splitlines())

        # B. Absolute worst-case full-load capacity check (real finish12 + retry + RETURN_DISK Save)
        saved_bytes = rep.call("h_emit_report_mode", 1, 0)
        saved_ptr = rep.call("h_saved_ptr")
        raw = rep.read_bytes(saved_ptr, saved_bytes)
        text = raw.decode("utf-16")
        code_units = len(raw) // 2 - 1  # excluding BOM
        self.assertLessEqual(code_units, 40959, f"worst-case overflow: {code_units} > 40959")
        lines = text.splitlines()
        self.assertIn("T681=", "\n".join(lines))
        self.assertEqual(sum(l.startswith("A681=") for l in lines), 4)
        self.assertEqual(sum(l.startswith("N681=") for l in lines), 8)
        self.assertEqual(sum(l.startswith("RuleAbsent=") for l in lines), 1)
        self.assertEqual(sum(l.startswith("dllRemoved=") for l in lines), 1)
        self.assertEqual(lines[-2], report681.FOOTER)
        self.assertEqual(lines[-1], "[END]")
        self.assertEqual(sum(l.strip() == "[END]" for l in lines), 1)
        for tok in pair_check.FORBIDDEN:
            self.assertNotIn(tok, text, f"worst-case report contained FORBIDDEN {tok!r}")
        exp_max, is_comp_max = report681.expand_compact_traces(lines)
        self.assertTrue(is_comp_max)
        self.assertEqual(sum(l.startswith("P66 ") for l in exp_max), 240)
        self.assertEqual(sum(l.startswith("S66 ") for l in exp_max), 243)
        self.assertEqual(sum(l.startswith("A68 ") for l in exp_max), 4)
        self.assertEqual(sum(l.startswith("N68 ") for l in exp_max), 8)
        print(f"\n[6.81 ARM worst-case full-load] UTF-16 code units={code_units}/40959 (COMPACT, 0 lost)")

        # C. Realistic valid full-trace ARM reports: PLAIN and forced-COMPACT
        b_plain = rep.call("h_emit_report_mode", 2, 0)
        t_plain = rep.read_bytes(saved_ptr, b_plain).decode("utf-16")
        b_comp = rep.call("h_emit_report_mode", 2, 1)
        t_comp = rep.read_bytes(saved_ptr, b_comp).decode("utf-16")
        out_plain = pair_check.summary(t_plain, details=True)
        out_comp = pair_check.summary(t_comp, details=True)
        self.assertTrue(out_plain.startswith("SD681_SINGLE_TOUCH_120S"), out_plain)
        self.assertTrue(out_comp.startswith("SD681_SINGLE_TOUCH_120S"), out_comp)
        self.assertIn("traceFormat=PLAIN", out_plain)
        self.assertIn("traceFormat=COMPACT", out_comp)
        self.assertEqual(out_plain.replace("traceFormat=PLAIN", "X"),
                         out_comp.replace("traceFormat=COMPACT", "X"))

    def test_06_report681_parser_stages_negatives_and_qh75_compat(self):
        # QH75 & QM89 exact compatibility
        qh = pair_check.read_report(ROOT / "release/SD680/CEProbe/QH75.TXT")
        qm = pair_check.read_report(ROOT / "reports/A4L/QM89.TXT")
        out_qh = pair_check.summary(qh, details=True)
        out_qm = pair_check.summary(qm, details=True)
        self.assertEqual(out_qh, out_qm)
        self.assertTrue(out_qh.startswith("SD680_HWVID_RECOVER_120S"))
        self.assertEqual(len(out_qh.splitlines()), 17)

        # Build a baseline valid 6.81 text from ARM mode 2
        rep = ArmElf(self.swap681_elf)
        saved_ptr = rep.call("h_saved_ptr")
        b_plain = rep.call("h_emit_report_mode", 2, 0)
        base_text = rep.read_bytes(saved_ptr, b_plain).decode("utf-16")
        base_lines = base_text.splitlines()

        def with_rows(mut):
            ls = list(base_lines)
            mut(ls)
            return pair_check._assess("\r\n".join(ls) + "\r\n", details673=True)

        def set_row(ls, prefix, vals):
            idx = next(i for i, l in enumerate(ls) if l.startswith(prefix + "="))
            ls[idx] = f"{prefix}=" + ",".join(str(x) for x in vals)

        # All 6 stage classifications
        def set_zero_video(ls):
            set_row(ls, "lwI681State", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Ms", [0, 0, 0, 0, 0, 0, 9500, 0])
            set_row(ls, "lwI681Flow", [10000, 0, 5, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Tx", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681In", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Pipe", [1, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Ui", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Local", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Cost", [0, 0, 0, 0, 0, 0, 0, 0])
            idx = next(i for i, l in enumerate(ls) if l.startswith("lwV680Width="))
            ls[idx] = ls[idx].replace("lwV680DecOk=5", "lwV680DecOk=0").replace("lwV680RenOk=5", "lwV680RenOk=0").replace("lwV680FbRenOk=5", "lwV680FbRenOk=0").replace("lwV680MaxDecMs=400", "lwV680MaxDecMs=0").replace("lwV680MaxRenMs=15", "lwV680MaxRenMs=0")
        self.assertIn("stage=NO_VIDEO", with_rows(set_zero_video))

        def set_no_win(ls):
            set_row(ls, "lwI681State", [0, 2, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Ui", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Local", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681In", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Pipe", [1, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Tx", [0, 0, 0, 0, 0, 0, 0, 0])
            set_row(ls, "lwI681Ms", [12000, 0, 0, 0, 0, 0, 9500, 24000])
            set_row(ls, "lwI681Flow", [10000, 0, 5, 0, 5, 0, 0, 0])
        self.assertIn("stage=NO_WINDOW_INPUT", with_rows(set_no_win))

        def set_local_only(ls):
            set_no_win(ls)
            set_row(ls, "lwI681Ui", [1, 0, 1, 0, 0, 0, 0, 1])
        self.assertIn("stage=LOCAL_OR_OUTSIDE_ONLY", with_rows(set_local_only))

        def set_not_ready(ls):
            set_no_win(ls)
            set_row(ls, "lwI681Ui", [1, 0, 1, 1, 0, 0, 0, 0])
            set_row(ls, "lwI681Ms", [12000, 15000, 0, 0, 0, 0, 9500, 24000])
        self.assertIn("stage=NOT_READY_OR_BLOCKED", with_rows(set_not_ready))

        def set_written_no_post(ls):
            set_row(ls, "lwI681Ms", [12000, 15000, 15020, 0, 0, 150000, 9500, 24000])
            set_row(ls, "lwI681Flow", [10000, 0, 5, 0, 5, 0, 0, 0])
        self.assertIn("stage=WRITTEN_NO_POST_FRAME", with_rows(set_written_no_post))

        out_shown = pair_check.summary(base_text, details=True)
        self.assertIn("stage=WRITTEN_POST_FRAME_SHOWN", out_shown)
        self.assertIn("phoneEffect=NOT_MEASURED_HUMAN_CONFIRM_REQUIRED", out_shown)

        # Negative matrix
        cases = {
            "missing_i681": lambda ls: ls.pop(next(i for i, l in enumerate(ls) if l.startswith("lwI681Ui="))),
            "dup_i681": lambda ls: ls.insert(next(i for i, l in enumerate(ls) if l.startswith("lwI681Ui=")), ls[next(i for i, l in enumerate(ls) if l.startswith("lwI681Ui="))]),
            "missing_usb_cnt": lambda ls: ls.pop(next(i for i, l in enumerate(ls) if l.startswith("localUsbCount="))),
            "missing_footer": lambda ls: ls.pop(-2),
            "truncated_end": lambda ls: ls.pop(-1),
            "cleanup_fail": lambda ls: ls.__setitem__(next(i for i, l in enumerate(ls) if l.startswith("RuleAbsent=")), "RuleAbsent=0 cleanupCode=5"),
            "wipe_fail": lambda ls: ls.__setitem__(next(i for i, l in enumerate(ls) if l.startswith("wipe46=")), "wipe46=0 dllWiped=1 preWiped=1 muxConns=0 muxTx=0 muxRx=0 muxReads=0 partialAcks=0"),
            "write_before_input": lambda ls: set_row(ls, "lwI681Ms", [12000, 15050, 15020, 15200, 15500, 0, 9500, 24000]),
            "input_before_frame": lambda ls: set_row(ls, "lwI681Ms", [16000, 15000, 15020, 15200, 15500, 0, 9500, 24000]),
            "got_before_write": lambda ls: set_row(ls, "lwI681Ms", [12000, 15000, 15020, 15010, 15500, 0, 9500, 24000]),
            "close_before_last": lambda ls: (set_row(ls, "lwI681Ms", [12000, 15000, 15020, 15200, 15500, 20000, 9500, 24000]), set_row(ls, "lwI681State", [0, 2, 0, 0, 0, 0, 0, 1])),
            "output_mismatch": lambda ls: set_row(ls, "lwI681Tx", [1, 2, 1, 0, 0, 0, 0, 3]),
            "render_split": lambda ls: set_row(ls, "lwI681Flow", [6000, 4000, 3, 2, 2, 2, 0, 0]),
            "bytes_split": lambda ls: set_row(ls, "lwI681Flow", [6000, 3999, 3, 2, 3, 2, 0, 0]),
            "peak_over_cap": lambda ls: set_row(ls, "lwI681In", [1, 2, 1, 0, 8, 0, 65, 0]),
            "confirm_gt_ask": lambda ls: set_row(ls, "lwI681Local", [0, 0, 1, 0, 0, 0, 0, 0]),
            "held_stop_bool": lambda ls: set_row(ls, "lwI681In", [1, 2, 1, 0, 8, 0, 2, 2]),
        }
        for name, mut in cases.items():
            out = with_rows(mut)
            first = out.splitlines()[0]
            if name == "truncated_end":
                self.assertEqual(first, "INCOMPLETE", name)
            elif name == "cleanup_fail":
                self.assertEqual(first, "CLEANUP", name)
            elif name == "wipe_fail":
                self.assertEqual(first, "WIPE", name)
            else:
                self.assertEqual(first, "SD681_INCONSISTENT", f"{name}: got {out}")

        # Mixed 6.80 + 6.81 (both directions)
        qh_lines = qh.splitlines()
        self.assertEqual(pair_check._assess("\r\n".join(qh_lines + ["lwI681Ui=0,0,0,0,0,0,0,0"]), details673=True), "MIXED_REPORT")
        self.assertEqual(report676.summary(qh_lines + ["T681=P000000000000"], pair_check.LAB_FIELDS), "MIXED_REPORT")
        self.assertEqual(pair_check._assess("\r\n".join(base_lines[:-1] + ["T681=P000000000000", "[END]"]), details673=True).splitlines()[0], "SD681_INCONSISTENT")
        # Bad compact char & 36-bit overflow
        b_comp = rep.call("h_emit_report_mode", 2, 1)
        comp_lines = rep.read_bytes(saved_ptr, b_comp).decode("utf-16").splitlines()
        t_idx = next(i for i, l in enumerate(comp_lines) if l.startswith("T681="))
        bad_ch = list(comp_lines)
        bad_ch[t_idx] = "T681=P!!!!!!000000"
        self.assertEqual(pair_check._assess("\r\n".join(bad_ch), details673=True).splitlines()[0], "SD681_INCONSISTENT")
        ovf = list(comp_lines)
        ovf[t_idx] = "T681=P//////000000"
        self.assertEqual(pair_check._assess("\r\n".join(ovf), details673=True).splitlines()[0], "SD681_INCONSISTENT")

    def test_07_staged_binaries_and_abi_when_present(self):
        stage = os.environ.get("SD681_QA_STAGE")
        if not stage:
            self.skipTest("SD681_QA_STAGE not set (checked during build_sd681.py --release)")
        sd_hash, helper_hash = build_sd681.verify(stage)
        self.assertEqual(len(sd_hash), 64)
        self.assertEqual(len(helper_hash), 64)
        drv = (Path(stage) / build_sd681.DRIVER).read_bytes()
        imps = build_sd681.pe_imports(drv)
        self.assertEqual(set(imps.keys()), {"COREDLL.DLL"})
        self.assertEqual(imps["COREDLL.DLL"], build_sd681.EXPECTED_DLL_IMPORTS)


if __name__ == "__main__":
    unittest.main()
