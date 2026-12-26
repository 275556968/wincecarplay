"""Comprehensive offline ARMv4T Unicorn verification suite for CEProbe 6.82 SD.

Covers:
1. Real ARMv4T cleanupCode regression & fix (verbatim probe/swap.c + screen12.h):
   - 6.81 (-DNEXT681) reproduces RuleAbsent=1 cleanupCode=2 after restore() + release_dll().
   - 6.82 (-DNEXT682) produces RuleAbsent=1 cleanupCode=0 on normal cleanup.
   - 6.82 preserves RuleAbsent=0 cleanupCode=5 when RegDeleteKeyW fails (never masks real errors).
2. Real ARMv4T lwIP 2.2.1 + verbatim net633/port.c (-DNET682) port-7003 TCP stall telemetry:
   - 16 in-order 1440-byte segments (ScrSegInOrder=16, zero stalls).
   - Missing 1 segment + 5 ahead segments (ScrSegAhead=5, ScrOoseqHit>=1, ScrLastInfo dir=AHEAD).
   - Behind retransmit (ScrSegBehind=1, ScrLastInfo dir=BEHIND).
   - Corrupted TCP checksum on in-order segment (ScrInOrderDrop=1, ScrLastInfo dir=INORDER_DROP).
3. Real ARMv4T verbatim net633/port.c (-DNET682) feed680 NCM tail & drop telemetry:
   - Valid NTB + trailing non-zero bytes -> NcmDropNoNcmh, NcmMaxTailPrev, NcmMaxTailKind=NZ_OTHER.
   - Leading zero+garbage bytes before valid NTB -> NcmDropFound, NcmMaxTailKind=ZERO_LEAD.
   - Bad NCMH header -> NcmDropBadHdr.
   - Bad NDP signature -> NcmDropBadNtb, NcmBadMask & N682_BAD_NDP_SIG.
   - Stream buffer overflow -> NcmDropOverflow.
   - Exact sum(5 NcmDrop*) == lwN680Resyncs.
4. Real ARMv4T worst-case full-load report capacity (<= 40,959 UTF-16 code units, single [END],
   zero FORBIDDEN) + realistic 6.82 plain/compact pair_check parsing + negative/mixed matrix +
   QM89/QM90/QM91 real-car field report compatibility.
5. Staged binary verification when SD682_QA_STAGE is set.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd682
from test_sd680 import (
    Model680,
    TcpConn,
    DUT_IP,
    PEER_IP,
    ipv6_checksum,
    make_eth_ipv6,
    make_tcp_eth,
    ncm_block,
)
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report681  # noqa: E402
import report682  # noqa: E402


# ---------------------------------------------------------------------------
# Part 1 & 4: Real ARMv4T harness for verbatim probe/swap.c (6.81 vs 6.82)
# ---------------------------------------------------------------------------
EXTRA_682_SHIMS_C = r'''
unsigned g_reg_present = 1u;
unsigned g_reg_del_rc = 0u;
unsigned g_reg_open_calls = 0u;
const unsigned char *g_stamp_ptr = 0;
unsigned g_stamp_len = 0u;
const C *g_dll_ptr = 0;
unsigned g_dll_len = 0u;

static U mock682_RegOpenKeyExW(U root, const C *sub, U opt, U sam, U *out) {
    (void)root; (void)opt; (void)sam;
    g_reg_open_calls++;
    if (sub && sub[0] == L'D' && sub[1] == L'r') {
        if (out) *out = 0x1000u;
        return 0u;
    }
    if (g_reg_present) {
        if (out) *out = 0x2000u;
        return 0u;
    }
    return 2u; /* ERROR_FILE_NOT_FOUND */
}
static U mock682_RegQueryValueExW(U key, const C *name, U res, U *type, void *buf, U *n) {
    (void)key; (void)res;
    if (!g_reg_present) return 2u;
    if (name && name[0] == L'D' && name[1] == L'L' && name[2] == L'L' && name[3] == 0) {
        if (type) *type = 1u;
        if (buf && n && *n >= g_dll_len && g_dll_ptr) { memcpy(buf, g_dll_ptr, g_dll_len); *n = g_dll_len; return 0u; }
        return 234u;
    }
    if (name && name[0] == L'C' && name[1] == L'E') {
        if (type) *type = 3u;
        if (buf && n && *n >= g_stamp_len && g_stamp_ptr) { memcpy(buf, g_stamp_ptr, g_stamp_len); *n = g_stamp_len; return 0u; }
        return 234u;
    }
    return 2u;
}
static U mock682_RegQueryInfoKeyW(U key, void *a, void *b, void *c, U *keys, void *d, void *e, U *vals, void *f, void *g, void *h, void *i) {
    (void)key; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i;
    if (keys) *keys = 0u;
    if (vals) *vals = 1u;
    return 0u;
}
static U mock682_RegDeleteValueW(U key, const C *name) { (void)key; (void)name; return 0u; }
static U mock682_RegDeleteKeyW(U root, const C *sub) {
    (void)root;
    if (g_reg_del_rc == 0u) {
        if (sub && sub[0] == L'1' && sub[1] == L'4') g_reg_present = 0u;
        return 0u;
    }
    return g_reg_del_rc;
}
'''

EXTRA_682_HARNESS_C = r'''
extern unsigned g_reg_present;
extern unsigned g_reg_del_rc;
extern unsigned g_reg_open_calls;
extern const unsigned char *g_stamp_ptr;
extern unsigned g_stamp_len;
extern const C *g_dll_ptr;
extern unsigned g_dll_len;

unsigned h682_test_cleanup(unsigned del_rc) {
    g_reg_present = 1u;
    g_reg_del_rc = del_rc;
    g_reg_open_calls = 0u;
    g_stamp_ptr = (const unsigned char *)stamp12;
    g_stamp_len = sizeof(stamp12);
    g_dll_ptr = DLL12;
    g_dll_len = sizeof(DLL12);
    g_saved_bytes = 0u;
    len = 0u;
    g_tick = 50000u;
    core = GetModuleHandleW(L"coredll.dll");
    (void)reg12();
    g_ring_ptr = &g_ring_storage;
    memset(&g_sess, 0, sizeof(g_sess));
    snap = (Snapshot *)&g_sess;
    owned12 = 1u;
    clean = 0u;
    regcode = 0u;
    dllGone = 0u;
    phase = RETURN_DISK;
    playing = 0u;

    /* Run exact restore() sequence (deletes rule, then calls release_dll -> state12) */
    restore();
    /* Now simulate tapping Save on RETURN_DISK */
    video_click(g_mock_win_h, 10u + RETURN_DISK);
    return g_saved_bytes;
}

unsigned h682_get_clean(void) { return clean; }
unsigned h682_get_regcode(void) { return regcode; }
unsigned h682_get_reg_opens(void) { return g_reg_open_calls; }

#ifdef NEXT682
unsigned h682_emit_report_mode(unsigned mode, unsigned force_compact) {
    /* mode 1: worst-case full load; mode 2: realistic valid 6.82 report */
    unsigned n = h_emit_report_mode(mode, force_compact);
    if (mode == 1u) {
        /* Re-emit with max uint32 in all 22 net682 fields + 6.82 header */
        len = 0u;
        g_saved_bytes = 0u;
        Session20 *x = session20();
        Timing640Stat *tm = &x->timing640;
        for (U i = 0; i < NET682_COUNT; i++) tm->net682[i] = 0xffffffffu;
        put(0xfeff);
        add(L"CEProbe 6.82 / 05AC:12A8 / cfg6 NCM 3/4 stall-diag + single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
        add(L"Launcher exited; drive marker OK\r\n");
        field(L"localUsbCount=", 160u); add(L"\r\n");
        host15();
        finish12(g_mock_win_h, L"videoTimerFailed");
        clean = 1u; regcode = 0u; dllGone = 1u;
        video_click(g_mock_win_h, 10u + RETURN_DISK);
        return g_saved_bytes;
    }
    if (mode == 2u) {
        len = 0u;
        g_saved_bytes = 0u;
        Session20 *x = session20();
        Timing640Stat *tm = &x->timing640;
        /* Populate coherent 6.82 stall & NCM tail counters matching lwN680Resyncs=0, lwTailMax=0 */
        tm->net682[N682_ScrSegTotal]     = 20u;
        tm->net682[N682_ScrSegInOrder]   = 15u;
        tm->net682[N682_ScrSegBehind]    = 1u;
        tm->net682[N682_ScrSegAhead]     = 4u;
        tm->net682[N682_ScrSegNoPcb]     = 0u;
        tm->net682[N682_ScrInOrderDrop]  = 0u;
        tm->net682[N682_ScrInputErr]     = 0u;
        tm->net682[N682_ScrOoseqHit]     = 4u;
        tm->net682[N682_ScrFirstStallMs] = 15200u;
        tm->net682[N682_ScrLastStallMs]  = 21000u;
        tm->net682[N682_ScrLastDelta]    = 5760u;
        tm->net682[N682_ScrLastInfo]     = (N682_DIR_AHEAD << 24) | (0x18u << 16) | 1440u;
        tm->net682[N682_NcmDropNoNcmh]   = 0u;
        tm->net682[N682_NcmDropFound]    = 0u;
        tm->net682[N682_NcmDropBadNtb]   = 0u;
        tm->net682[N682_NcmDropOverflow] = 0u;
        tm->net682[N682_NcmDropBadHdr]   = 0u;
        tm->net682[N682_NcmBadMask]      = 0u;
        tm->net682[N682_NcmMaxUsbBytes]  = 4096u;
        tm->net682[N682_NcmMaxTailUsb]   = 0u;
        tm->net682[N682_NcmMaxTailPrev]  = 0u;
        tm->net682[N682_NcmMaxTailKind]  = 0u;
        put(0xfeff);
        add(L"CEProbe 6.82 / 05AC:12A8 / cfg6 NCM 3/4 stall-diag + single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
        add(L"Launcher exited; drive marker OK\r\n");
        field(L"localUsbCount=", 1u); add(L"\r\n");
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
        clean = 1u; regcode = 0u; dllGone = 1u;
        phase = RETURN_DISK;
        video_click(g_mock_win_h, 10u + RETURN_DISK);
        return g_saved_bytes;
    }
    return n;
}
#endif
'''


_EDGE_CACHE = None


def _get_edge_objs():
    global _EDGE_CACHE
    if _EDGE_CACHE is None:
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="edge682_ut_"))
        _EDGE_CACHE = build_sd682.edge264_objects(td)
    return _EDGE_CACHE


def _build_swap_elf(version: int):
    """Build real ARMv4T ELF from verbatim probe/swap.c for version 681 or 682."""
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix=f"swap{version}_ut_"))
    (td / f"observer{version}.h").write_text(
        f"static const unsigned char observer{version}[16] = {{0}};\n", encoding="ascii"
    )
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, version + 1))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, version + 1)),
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    patched_mocks = SWAP_MOCKS_C.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    assert "mock682_RegOpenKeyExW" in patched_mocks
    shims_c.write_text(patched_mocks.replace("void *GetProcAddressW", EXTRA_682_SHIMS_C + "\nvoid *GetProcAddressW"), encoding="utf-8")
    main_c = td / "harness.c"
    main_c.write_text(SWAP_HARNESS_C + "\n" + EXTRA_682_HARNESS_C, encoding="utf-8")

    shims_o = td / "shims.o"
    main_o = td / "harness.o"
    build.compile_arm(shims_c, shims_o, "-I", str(ROOT), "-I", str(ROOT / "net633"),
                      "-I", str(ROOT / "driver/iphone/edge264_wince"),
                      "-ffunction-sections", "-fdata-sections", "-Wno-unused-function")
    build.compile_arm(main_c, main_o, *media, "-Wno-unused-function")

    elf = td / f"swap{version}.elf"
    keep_syms = [
        "h682_test_cleanup", "h682_get_clean", "h682_get_regcode", "h682_get_reg_opens",
        "h_saved_ptr", "h_report_ptr", "h_report_len",
    ]
    if version >= 682:
        keep_syms.append("h682_emit_report_mode")
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    edge_objs = _get_edge_objs()
    cmd = [
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h682_test_cleanup",
        *[arg for s in keep_syms for arg in ("-u", s)],
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ]
    subprocess.run(cmd, check=True)
    return ArmElf(elf)


# ---------------------------------------------------------------------------
# Part 2 & 3: Real compiled NET682SIM.DLL (port.c + pair649.c + lwIP + BearSSL)
# ---------------------------------------------------------------------------
def _build_net682_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net682sim_"))
    objects, lwflags = build_sd682.network_objects(stage)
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
            "-DNET678", "-DNET679", "-DNET680", "-DNET681", "-DNET682",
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
        '#include "net633/net682_fields.h"\n'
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
        '    case 6: return NET682_BASE;\n'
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
            "NET682SIM", "-I", str(ROOT), "-I", str(ROOT / "net633"),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET682SIM.DLL"


_N682_NAMES = (
    "ScrSegTotal", "ScrSegInOrder", "ScrSegBehind", "ScrSegAhead",
    "ScrSegNoPcb", "ScrInOrderDrop", "ScrInputErr", "ScrOoseqHit",
    "ScrFirstStallMs", "ScrLastStallMs", "ScrLastDelta", "ScrLastInfo",
    "NcmDropNoNcmh", "NcmDropFound", "NcmDropBadNtb", "NcmDropOverflow",
    "NcmDropBadHdr", "NcmBadMask", "NcmMaxUsbBytes", "NcmMaxTailUsb",
    "NcmMaxTailPrev", "NcmMaxTailKind",
)


def _read_n682(m: Model680):
    base = m.call("get_base680", 6) & 0xffffffff
    return {k: m.stat(base + i) & 0xffffffff for i, k in enumerate(_N682_NAMES)}


def _make_bad_cksum_tcp_eth(sport, dport, seq, ack, flags, payload):
    seg = bytearray(struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, 0x50, flags, 49152, 0, 0) + payload)
    ck = ipv6_checksum(PEER_IP, DUT_IP, 6, seg)
    struct.pack_into("!H", seg, 16, ck ^ 0x55aa)  # Deliberately corrupt TCP checksum
    return make_eth_ipv6(6, bytes(seg))


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------
class TestCleanupCode682(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf681 = _build_swap_elf(681)
        cls.elf682 = _build_swap_elf(682)

    def _read_saved(self, elf, nbytes):
        ptr = elf.call("h_saved_ptr")
        return bytes(elf.mu.mem_read(ptr, nbytes)).decode("utf-16le").lstrip("\ufeff")

    def test_681_reproduces_false_cleanup_code_2(self):
        nbytes = self.elf681.call("h682_test_cleanup", 0)
        text = self._read_saved(self.elf681, nbytes)
        self.assertEqual(self.elf681.call("h682_get_clean"), 1)
        self.assertEqual(self.elf681.call("h682_get_regcode"), 2)
        self.assertIn("RuleAbsent=1 cleanupCode=2\r\n", text)

    def test_682_fixes_normal_cleanup_to_zero(self):
        nbytes = self.elf682.call("h682_test_cleanup", 0)
        text = self._read_saved(self.elf682, nbytes)
        self.assertEqual(self.elf682.call("h682_get_clean"), 1)
        self.assertEqual(self.elf682.call("h682_get_regcode"), 0)
        self.assertIn("RuleAbsent=1 cleanupCode=0\r\n", text)

    def test_682_preserves_real_cleanup_failure(self):
        nbytes = self.elf682.call("h682_test_cleanup", 5)
        text = self._read_saved(self.elf682, nbytes)
        self.assertEqual(self.elf682.call("h682_get_clean"), 0)
        self.assertEqual(self.elf682.call("h682_get_regcode"), 5)
        self.assertIn("RuleAbsent=0 cleanupCode=5\r\n", text)


class TestNet682PortTelemetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net682_dll()

    def test_port7003_four_scenarios(self):
        m = Model680(self.dll_path, attach_ring=True)
        conn = TcpConn(m, sport=51234, dport=7003, iss=0x10000000)
        conn.connect()

        # Scenario A: 16 in-order 1440-byte segments
        seg_len = 1440
        for i in range(16):
            eth = make_tcp_eth(conn.sport, conn.dport, conn.seq, conn.ack, 0x18, bytes([0x41 + (i & 15)]) * seg_len)
            m.feed_ncm(ncm_block(eth), dt=20)
            conn.seq = (conn.seq + seg_len) & 0xffffffff
        st = _read_n682(m)
        self.assertEqual(st["ScrSegTotal"], 16)
        self.assertEqual(st["ScrSegInOrder"], 16)
        self.assertEqual(st["ScrSegBehind"], 0)
        self.assertEqual(st["ScrSegAhead"], 0)
        self.assertEqual(st["ScrSegNoPcb"], 0)
        self.assertEqual(st["ScrInOrderDrop"], 0)
        self.assertEqual(st["ScrInputErr"], 0)
        self.assertEqual(st["ScrOoseqHit"], 0)
        self.assertEqual(st["ScrFirstStallMs"], 0)
        self.assertEqual(st["ScrLastStallMs"], 0)
        self.assertEqual(st["ScrLastDelta"], 0)
        self.assertEqual(st["ScrLastInfo"], 0)

        # Scenario B: skip 1440 bytes (gap), send 5 ahead segments
        gap_seq = conn.seq
        for k in range(1, 6):
            eth = make_tcp_eth(conn.sport, conn.dport, gap_seq + k * seg_len, conn.ack, 0x18, b"\x55" * seg_len)
            m.feed_ncm(ncm_block(eth), dt=50)
        st = _read_n682(m)
        self.assertEqual(st["ScrSegTotal"], 21)
        self.assertEqual(st["ScrSegInOrder"], 16)
        self.assertEqual(st["ScrSegAhead"], 5)
        self.assertGreaterEqual(st["ScrOoseqHit"], 1)
        self.assertGreater(st["ScrFirstStallMs"], 0)
        self.assertGreaterEqual(st["ScrLastStallMs"], st["ScrFirstStallMs"])
        self.assertEqual(st["ScrLastDelta"], 5 * seg_len)
        self.assertEqual((st["ScrLastInfo"] >> 24) & 0xff, 3)  # N682_DIR_AHEAD
        self.assertEqual(st["ScrLastInfo"] & 0xffff, seg_len)

        # Scenario C: behind retransmit (already ACKed sequence)
        old_seq = gap_seq - seg_len
        eth = make_tcp_eth(conn.sport, conn.dport, old_seq, conn.ack, 0x18, b"\x33" * seg_len)
        m.feed_ncm(ncm_block(eth), dt=50)
        st = _read_n682(m)
        self.assertEqual(st["ScrSegTotal"], 22)
        self.assertEqual(st["ScrSegBehind"], 1)
        self.assertEqual((st["ScrLastInfo"] >> 24) & 0xff, 2)  # N682_DIR_BEHIND
        self.assertEqual(st["ScrLastDelta"], seg_len)

        # Scenario D: in-order segment with corrupted TCP checksum -> lwIP drops it
        bad_eth = _make_bad_cksum_tcp_eth(conn.sport, conn.dport, gap_seq, conn.ack, 0x18, b"\x77" * seg_len)
        m.feed_ncm(ncm_block(bad_eth), dt=50)
        st = _read_n682(m)
        self.assertEqual(st["ScrSegTotal"], 23)
        self.assertEqual(st["ScrSegInOrder"], 17)
        self.assertEqual(st["ScrInOrderDrop"], 1)
        self.assertEqual((st["ScrLastInfo"] >> 24) & 0xff, 1)  # N682_DIR_INORDER_DRP
        self.assertEqual(st["ScrLastDelta"], 0)

    def test_feed680_ncm_tail_and_drop_branches(self):
        m = Model680(self.dll_path, attach_ring=False)
        dummy_eth = make_eth_ipv6(58, b"\x80\x00\x00\x00" + b"\x00" * 16)
        valid_ntb = ncm_block(dummy_eth)

        # 1. Valid NTB + trailing non-zero bytes (no NCMH) -> NcmDropNoNcmh + NcmMaxTailPrev
        tail_nz = b"\xAB" * 200
        usb1 = valid_ntb + tail_nz
        m.feed_ncm(usb1, dt=10)
        st = _read_n682(m)
        self.assertEqual(st["NcmDropNoNcmh"], 1)
        self.assertEqual(st["NcmMaxUsbBytes"], len(usb1))
        self.assertEqual(st["NcmMaxTailUsb"], len(usb1))
        self.assertEqual(st["NcmMaxTailPrev"], len(valid_ntb))
        self.assertEqual(st["NcmMaxTailKind"], 2)  # N682_TAIL_NZ_OTHER

        # Flush the 11 residual 0xAB bytes with a clean NTB before Scenario 2
        m.feed_ncm(valid_ntb, dt=10)

        # 2. Leading zero-padded garbage (larger than previous tail) + valid NTB -> NcmDropFound + ZERO_LEAD
        lead_zero = (b"\x00" * 32) + (b"\xCD" * 300)
        usb2 = lead_zero + valid_ntb
        m.feed_ncm(usb2, dt=10)
        st = _read_n682(m)
        self.assertEqual(st["NcmDropFound"], 2)
        self.assertEqual(st["NcmMaxTailKind"], 5)  # N682_TAIL_ZERO_LEAD

        # 3. Bad NCMH header (hl=99 != 12) -> NcmDropBadHdr
        bad_hdr = struct.pack("<4sHHHH", b"NCMH", 99, 1, 64, 12) + b"\x00" * 52
        m.feed_ncm(bad_hdr + valid_ntb, dt=10)
        st = _read_n682(m)
        self.assertGreaterEqual(st["NcmDropBadHdr"], 1)

        # 4. Bad NDP signature ("XXXX" instead of "NCM0"/"NCM1") -> NcmDropBadNtb + N682_BAD_NDP_SIG (bit 1)
        bad_ndp = struct.pack("<4sHHHH4sHH", b"NCMH", 12, 1, 40, 12, b"XXXX", 16, 0) + b"\x00" * 20
        m.feed_ncm(bad_ndp, dt=10)
        st = _read_n682(m)
        self.assertEqual(st["NcmDropBadNtb"], 1)
        self.assertTrue(st["NcmBadMask"] & (1 << 1))

        # 5. Overflow: park a split NTB (declares total=65000, send 30000 + 30000), then send 10000 (> 65536 cap)
        split_hdr = struct.pack("<4sHHHH", b"NCMH", 12, 1, 65000, 12) + b"\x11" * (30000 - 12)
        m.feed_ncm(split_hdr, dt=10)
        m.feed_ncm(b"\x22" * 30000, dt=10)
        m.feed_ncm(valid_ntb + b"\x33" * (10000 - len(valid_ntb)), dt=10)
        st = _read_n682(m)
        self.assertEqual(st["NcmDropOverflow"], 1)

        # Exact conservation: sum of 5 drop counters == lwN680Resyncs
        n680 = m.n680()
        drop_sum = (
            st["NcmDropNoNcmh"] + st["NcmDropFound"] + st["NcmDropBadNtb"]
            + st["NcmDropOverflow"] + st["NcmDropBadHdr"]
        )
        self.assertEqual(drop_sum, n680["Resyncs"])


class TestReport682AndCapacity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf682 = _build_swap_elf(682)

    def _emit_682(self, mode, force_compact=0):
        nbytes = self.elf682.call("h682_emit_report_mode", mode, force_compact)
        ptr = self.elf682.call("h_saved_ptr")
        return bytes(self.elf682.mu.mem_read(ptr, nbytes)).decode("utf-16le")

    def test_worst_case_capacity_and_safety(self):
        text = self._emit_682(1, 0)
        code_units = len(text)
        self.assertLessEqual(code_units, 40959, f"Worst-case 6.82 report overflowed: {code_units} > 40959")
        lines = text.lstrip("\ufeff").strip().splitlines()
        self.assertEqual(lines[0], report682.HEADER)
        self.assertEqual(lines[-1], "[END]")
        self.assertEqual(sum(l.strip() == "[END]" for l in lines), 1)
        for bad in pair_check.FORBIDDEN:
            self.assertNotIn(bad, text)

    def test_valid_682_plain_and_compact_reports(self):
        for compact in (0, 1):
            text = self._emit_682(2, compact)
            self.assertEqual(pair_check.assess(text), report682.VERDICT)
            det = pair_check._assess(text, details673=True)
            self.assertTrue(det.startswith(report682.VERDICT))
            self.assertIn("stall682 segs(tot/in/beh/ahd/nopcb)=20/15/1/4/0 ", det)
            self.assertIn("lastDir=AHEAD lastDelta=5760 ", det)
            self.assertIn("ncm682 drop(noNcmh/found/badNtb/ovf/badHdr)=0/0/0/0/0 ", det)

    def test_negative_and_mixed_matrix(self):
        valid_text = self._emit_682(2, 1)
        lines = valid_text.lstrip("\ufeff").strip().splitlines()

        # 1. Missing lwN682 row
        drop_row = [l for l in lines if not l.startswith("lwN682NcmDropNoNcmh=")]
        self.assertEqual(pair_check.assess("\n".join(drop_row)), report682.BAD_CODE)

        # 2. ScrSegTotal sum mismatch
        bad_sum = [
            l.replace("lwN682ScrSegTotal=20", "lwN682ScrSegTotal=21")
            if l.startswith("lwN682ScrSegTotal=") else l
            for l in lines
        ]
        self.assertEqual(pair_check.assess("\n".join(bad_sum)), report682.BAD_CODE)

        # 3. NcmDrop sum != lwN680Resyncs
        bad_drop = [
            l.replace("lwN682NcmDropNoNcmh=0", "lwN682NcmDropNoNcmh=1")
            if l.startswith("lwN682NcmDropNoNcmh=") else l
            for l in lines
        ]
        self.assertEqual(pair_check.assess("\n".join(bad_drop)), report682.BAD_CODE)

        # 4. NcmBadMask nonzero without NcmDropBadNtb
        bad_mask = [
            l.replace("lwN682NcmBadMask=0", "lwN682NcmBadMask=2")
            if l.startswith("lwN682NcmDropNoNcmh=") else l
            for l in lines
        ]
        self.assertEqual(pair_check.assess("\n".join(bad_mask)), report682.BAD_CODE)

        # 5. NcmMaxTailKind > 6
        bad_kind = [
            l.replace("lwN682NcmMaxTailKind=0", "lwN682NcmMaxTailKind=7")
            if l.startswith("lwN682NcmDropNoNcmh=") else l
            for l in lines
        ]
        self.assertEqual(pair_check.assess("\n".join(bad_kind)), report682.BAD_CODE)

        # 6. Stray lwN682 injected into 6.81 / 6.80 reports -> MIXED_REPORT
        qm89 = (ROOT / "reports/A4L/QM89.TXT").read_text(encoding="utf-16")
        qm90 = (ROOT / "reports/A4L/QM90.TXT").read_text(encoding="utf-16")
        qm91 = (ROOT / "reports/A4L/QM91.TXT").read_text(encoding="utf-16")
        self.assertEqual(pair_check.assess(qm89), "SD680_HWVID_RECOVER_120S")
        self.assertEqual(pair_check.assess(qm90), "CLEANUP")
        self.assertEqual(pair_check.assess(qm91), "CLEANUP")
        self.assertEqual(pair_check.assess(qm89.replace("[END]", "lwN682ScrSegTotal=0\r\n[END]")), "MIXED_REPORT")
        self.assertEqual(pair_check.assess(qm90.replace("[END]", "lwN682ScrSegTotal=0\r\n[END]")), "MIXED_REPORT")


class TestStagedBinary682(unittest.TestCase):
    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD682_QA_STAGE")
        if not stage:
            self.skipTest("SD682_QA_STAGE not set")
        exe_h, helper_h = build_sd682.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(helper_h), 64)


if __name__ == "__main__":
    unittest.main()
