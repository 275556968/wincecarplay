"""Offline verification for 6.75 R1 unified control/screen/USB-IN passive timeline.
Compiles and executes on ARMv4T (build.compile_arm + zig ld.lld + Unicorn):
  1. net633/screen674.h + net633/timeline675.h state machine
  2. Verbatim pump633 USB IN / stop branches from net633/port.c (6.74 vs 6.75 call order + latch)
  3. Verbatim scr_accept670 / scr_recv670 / scr_err675 callbacks from net633/port.c -> report675
  4. Real probe/swap.c UTF-16 formatter for conservative capacity calculation
  5. Full net633/port.c compile check with -Wall -Werror -DNET675
"""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0
import build
from build_sd665 import arm_profile, dependencies
from build_sd674 import NETFLAGS as NETFLAGS674
from driver.iphone import link668, pair_check, report674, report675

ROOT = Path(__file__).resolve().parent

S674_FIELDS = [
    "Accepts", "Reconnects", "ConcurrentAccepts", "PeerEofCount", "ErrCount",
    "OversizeCount", "StopReason", "StateAt10s",
    "RxBytes", "CompleteWireBytes", "PartialBytes", "UnclassifiedBytes",
    "PartialKind", "PartialExpected", "PartialHdrBytes", "PartialBodyBytes",
    "KeepaliveMsgs", "ConfigMsgs", "VideoCandMsgs", "EmptyVideoMsgs",
    "NonEmptyKeepaliveMsgs", "UnknownOpMsgs",
    "TimeFlags", "AcceptMs", "FirstRxRelMs", "LastRxRelMs",
    "FirstCfgRelMs", "FirstCandRelMs", "StopRelMs",
]

T675_FIELDS = [
    "Flags", "Setup1Ms", "RecordMs", "Setup2Ms",
    "CtrlEndKind", "CtrlEndMs", "ScrPostCtrlEndBytes", "ScrMaxRxGapMs",
    "ScrAcceptMs", "ScrFirstCandMs", "ScrLastCandMs", "ScrLastRxMs",
    "ScrStopMs", "PartialOp", "PartialStartMs", "PartialExpected",
    "PartialReceived", "UsbInPending673", "UsbInDoneCount", "UsbInDataCount",
    "UsbLastInDoneMs", "UsbLastInDataMs",
]

HARNESS_C = r'''
#include <stdint.h>
#include <stddef.h>
void *memset(void *d, int c, size_t n) {
    unsigned char *p = (unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
#include "screen674.h"
#include "timeline675.h"

static Screen674State g_scr;
static Timeline675State g_tl;

unsigned dispatch(const unsigned *cmd) {
    switch (cmd[0]) {
    case 0:
        scr674_reset_state(&g_scr);
        tl675_reset(&g_tl, cmd[1]);
        return TIMELINE675_COUNT;
    case 1:
        tl675_on_ctrl_stage(&g_tl, cmd[1], cmd[2]);
        return 0u;
    case 2:
        tl675_on_ctrl_end(&g_tl, cmd[1], cmd[2]);
        return 0u;
    case 3:
        scr674_on_accept(&g_scr, (const void*)(uintptr_t)cmd[1], cmd[2]);
        tl675_on_scr_accept(&g_tl, &g_scr, cmd[2]);
        return 0u;
    case 4: {
        unsigned prev = g_scr.st[S674_VideoCandMsgs];
        scr674_on_segment(&g_scr, (const void*)(uintptr_t)cmd[1],
                          (const unsigned char*)(uintptr_t)cmd[2], cmd[3], cmd[4]);
        tl675_on_scr_segment(&g_tl, &g_scr, (const void*)(uintptr_t)cmd[1],
                             prev, cmd[3], cmd[4]);
        return 0u;
    }
    case 5: {
        int wa = (g_scr.activePcb == (const void*)(uintptr_t)cmd[1]);
        scr674_on_eof(&g_scr, (const void*)(uintptr_t)cmd[1], cmd[2]);
        tl675_on_scr_close(&g_tl, &g_scr, (const void*)(uintptr_t)cmd[1], wa, cmd[2]);
        return 0u;
    }
    case 6: {
        int wa = (g_scr.activePcb == (const void*)(uintptr_t)cmd[1]);
        scr674_on_err(&g_scr, (const void*)(uintptr_t)cmd[1], cmd[2]);
        tl675_on_scr_close(&g_tl, &g_scr, (const void*)(uintptr_t)cmd[1], wa, cmd[2]);
        return 0u;
    }
    case 7: {
        int wa = (g_scr.activePcb != 0);
        scr674_on_stop(&g_scr, cmd[2]);
        tl675_on_stop(&g_tl, &g_scr, wa, cmd[1], cmd[2]);
        return 0u;
    }
    case 8:
        tl675_on_usb_in_done(&g_tl, (int)cmd[1], (int)cmd[2], cmd[3]);
        return 0u;
    case 9:
        return cmd[1] < SCREEN674_COUNT ? g_scr.st[cmd[1]] : 0u;
    case 10:
        return cmd[1] < TIMELINE675_COUNT ? g_tl.st[cmd[1]] : 0u;
    case 11:
        tl675_on_usb_stop_request(&g_tl, cmd[1]);
        return 0u;
    default:
        return 0xffffffffu;
    }
}
'''

PUMP_HARNESS_TEMPLATE = r'''
#include <stdint.h>
#include <stddef.h>
void *memset(void *d, int c, size_t n) {
    unsigned char *p = (unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef uint32_t u32_t;
typedef unsigned U;

#include "screen674.h"
#ifdef NET675
#include "timeline675.h"
static Timeline675State tl675;
#endif
static Screen674State scr674;

static unsigned state, clock_ms, previous, started, stopping;
static unsigned inPending673, inCancelling673, outPending673, outCancelling673, outSince673;
static unsigned inSubmitted, inStopCancel, outStopCancel, outTimeoutCancel, maxOutWaitMs;
static unsigned cancelled, writeError, shortWrite, full, rxBlocks, accepted, submitted;
static unsigned n648PostAccTx, saFull, nsFull, naFull, lastFeedErr, index633, ntx;
static u8_t rx[64], tx[1][64];
static unsigned txlen[1];
static unsigned pending, writing, since, cancelling;

static unsigned le(const u8_t *p) { return (unsigned)p[0] | ((unsigned)p[1] << 8); }
static void tick(unsigned dt) { clock_ms += dt; }
static int feed(unsigned id, unsigned n) { (void)id; (void)n; rxBlocks++; return 0; }

/* USB call log: op 1=bulk, 2=complete, 3=status, 4=abort, 5=release */
static unsigned ulog_op[256], ulog_h[256], ulog_n;
static void ulog(unsigned op, unsigned h) {
    if (ulog_n < 256u) { ulog_op[ulog_n] = op; ulog_h[ulog_n] = h; ulog_n++; }
}

/* Mock USB scriptable behavior */
static unsigned m_next_h = 100u;
static unsigned m_bulk_fail;
static unsigned m_complete_seq[32], m_complete_idx;
static unsigned m_status_cnt[32], m_status_err[32], m_status_idx;
static unsigned m_abort_ok = 1u, m_release_ok = 1u;

static U m_bulk(U pipe, void *a, void *b, U f, U len, u8_t *buf, U c) {
    (void)a; (void)b; (void)f; (void)len; (void)buf; (void)c;
    U h = m_bulk_fail ? 0u : m_next_h++;
    ulog(1u, pipe);
    return h;
}
static U m_complete(U h) {
    ulog(2u, h);
    if (m_complete_idx < 32u) return m_complete_seq[m_complete_idx++];
    return 0u;
}
static U m_status(U h, U *cnt, U *err) {
    ulog(3u, h);
    unsigned idx = m_status_idx < 32u ? m_status_idx++ : 31u;
    *cnt = m_status_cnt[idx];
    *err = m_status_err[idx];
    return 1u;
}
static U m_abort(U h, U f) {
    (void)f;
    ulog(4u, h);
    return m_abort_ok;
}
static U m_release(U h) {
    ulog(5u, h);
    return m_release_ok;
}

static void stop633(void) {
    if (state == 0u) return;
    if (state == 1u) {
#ifdef NET675
        int scr_was_active = (scr674.activePcb != 0);
        unsigned usb_in_pend = inPending673 != 0;
#endif
        scr674_on_stop(&scr674, clock_ms);
#ifdef NET675
        tl675_on_stop(&tl675, &scr674, scr_was_active, usb_in_pend, clock_ms);
#endif
    }
    state = 2u;
    inPending673 = inCancelling673 = outPending673 = outCancelling673 = outSince673 = 0u;
    stopping = 0u;
}

@PUMP633_VERBATIM@

static Host633 g_host;

unsigned dispatch(const unsigned *cmd) {
    switch (cmd[0]) {
    case 0: /* reset(epoch_ms) */
        memset(&g_host, 0, sizeof(g_host));
        g_host.bulk = m_bulk;
        g_host.complete = m_complete;
        g_host.status = m_status;
        g_host.abort = m_abort;
        g_host.release = m_release;
        state = 1u;
        clock_ms = cmd[1];
        previous = cmd[1];
        started = 0u;
        stopping = 0u;
        inPending673 = inCancelling673 = outPending673 = outCancelling673 = outSince673 = 0u;
        inSubmitted = inStopCancel = rxBlocks = 0u;
        ntx = index633 = 0u;
        ulog_n = 0u;
        m_next_h = 100u;
        m_bulk_fail = 0u;
        m_complete_idx = 0u;
        m_status_idx = 0u;
        m_abort_ok = 1u;
        m_release_ok = 1u;
        memset(m_complete_seq, 0, sizeof(m_complete_seq));
        memset(m_status_cnt, 0, sizeof(m_status_cnt));
        memset(m_status_err, 0, sizeof(m_status_err));
        scr674_reset_state(&scr674);
#ifdef NET675
        tl675_reset(&tl675, clock_ms);
#endif
        return 0u;
    case 1: /* set_complete(idx, val) */
        if (cmd[1] < 32u) m_complete_seq[cmd[1]] = cmd[2];
        return 0u;
    case 2: /* set_status(idx, cnt, err) */
        if (cmd[1] < 32u) { m_status_cnt[cmd[1]] = cmd[2]; m_status_err[cmd[1]] = cmd[3]; }
        return 0u;
    case 3: /* set_bulk_fail(val) */
        m_bulk_fail = cmd[1];
        return 0u;
    case 4: /* pump(now, stop) */
        return (unsigned)pump633(&g_host, 0x88u, 0x06u, cmd[1], cmd[2]);
    case 5: /* get t675 field */
#ifdef NET675
        if (cmd[1] == T675_UsbInPending673 && state == 1u && !(tl675.st[T675_Flags] & T675_F_USB_STOP_LATCHED))
            return inPending673 != 0;
        return cmd[1] < TIMELINE675_COUNT ? tl675.st[cmd[1]] : 0u;
#else
        return 0u;
#endif
    case 6: return ulog_n;
    case 7: return cmd[1] < 256u ? ulog_op[cmd[1]] : 0u;
    case 8: return cmd[1] < 256u ? ulog_h[cmd[1]] : 0u;
    case 9: return state;
    case 10: return inStopCancel;
    default: return 0xffffffffu;
    }
}
'''

PORT_CB_HARNESS_TEMPLATE = r'''
#include <stdint.h>
#include <stddef.h>
void *memset(void *d, int c, size_t n) {
    unsigned char *p = (unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
typedef int8_t err_t;
typedef uint32_t u32_t;
typedef uint16_t u16_t;
#define ERR_OK 0
#define ERR_VAL (-6)

struct tcp_pcb { unsigned id; };
struct pbuf { struct pbuf *next; void *payload; u16_t tot_len; u16_t len; };

enum { P670_ScrAccepted = 0, P670_ScrRxBytes = 1, P670_Setup1Seen = 2, P670_RecordSeen = 3, P670_Setup2Seen = 4, P670_COUNT = 5 };
static unsigned st670[P670_COUNT];
static unsigned g_now;
static u32_t sys_now(void) { return g_now; }

static err_t (*reg_recv)(void *, struct tcp_pcb *, struct pbuf *, err_t);
static void (*reg_err)(void *, err_t);
static void *reg_arg;
static void tcp_nagle_disable(struct tcp_pcb *p) { (void)p; }
static void tcp_arg(struct tcp_pcb *p, void *a) { (void)p; reg_arg = a; }
static void tcp_err(struct tcp_pcb *p, void (*fn)(void *, err_t)) { (void)p; reg_err = fn; }
static void tcp_recv(struct tcp_pcb *p, err_t (*fn)(void *, struct tcp_pcb *, struct pbuf *, err_t)) { (void)p; reg_recv = fn; }
static void tcp_recved(struct tcp_pcb *p, u16_t n) { (void)p; (void)n; }
static err_t tcp_close(struct tcp_pcb *p) { (void)p; return ERR_OK; }
static void pbuf_free(struct pbuf *p) { (void)p; }

#include "screen674.h"
#include "timeline675.h"
static Screen674State scr674;
static Timeline675State tl675;

@PORT_CB675@

static struct tcp_pcb g_pcb;
static struct pbuf g_pb[2];

unsigned dispatch(const unsigned *cmd) {
    switch (cmd[0]) {
    case 0:
        memset(st670, 0, sizeof(st670));
        scr674_reset_state(&scr674);
        tl675_reset(&tl675, cmd[1]);
        g_now = cmd[1];
        return 0u;
    case 1:
        g_now = cmd[2];
        g_pcb.id = cmd[1];
        scr_accept670(0, &g_pcb, ERR_OK);
        return 0u;
    case 2: /* two-node pbuf chain */
        g_now = cmd[5];
        g_pb[0].payload = (void*)(uintptr_t)cmd[1];
        g_pb[0].len = (u16_t)cmd[2];
        g_pb[0].next = cmd[4] ? &g_pb[1] : 0;
        g_pb[0].tot_len = (u16_t)(cmd[2] + cmd[4]);
        g_pb[1].payload = (void*)(uintptr_t)cmd[3];
        g_pb[1].len = (u16_t)cmd[4];
        g_pb[1].next = 0;
        g_pb[1].tot_len = (u16_t)cmd[4];
        reg_recv(0, &g_pcb, &g_pb[0], ERR_OK);
        return 0u;
    case 3:
        g_now = cmd[1];
        tl675_on_ctrl_end(&tl675, cmd[2], g_now);
        return 0u;
    case 4:
        g_now = cmd[1];
        tl675_on_usb_stop_request(&tl675, 1u);
        {
            int wa = (scr674.activePcb != 0);
            scr674_on_stop(&scr674, g_now);
            tl675_on_stop(&tl675, &scr674, wa, 0u, g_now);
        }
        return 0u;
    case 5: return cmd[1] < SCREEN674_COUNT ? scr674.st[cmd[1]] : 0u;
    case 6: return cmd[1] < TIMELINE675_COUNT ? tl675.st[cmd[1]] : 0u;
    default: return 0xffffffffu;
    }
}
'''

FMT675_HARNESS_TEMPLATE = r'''
typedef unsigned U;
typedef unsigned short C;
#include "screen674_fields.h"
#include "timeline675_fields.h"
@FORMATTER@
unsigned dispatch(const unsigned *cmd) {
    len = 0u;
    if (cmd[0] == 0u) {
#define WIDE674(value) L##value
#define FIELD674(name) field(L"lwS674" WIDE674(#name) L"=", 0xffffffffu); put(' ');
        SCREEN674_ROW0(FIELD674) add(L"\r\n");
        SCREEN674_ROW1(FIELD674) add(L"\r\n");
        SCREEN674_ROW2(FIELD674) add(L"\r\n");
        SCREEN674_ROW3(FIELD674) add(L"\r\n");
#undef FIELD674
#undef WIDE674
        return len;
    }
#define WIDE675(value) L##value
#define FIELD675(name) field(L"lwT675" WIDE675(#name) L"=", 0xffffffffu); put(' ');
    TIMELINE675_ROW0(FIELD675) add(L"\r\n");
    TIMELINE675_ROW1(FIELD675) add(L"\r\n");
    TIMELINE675_ROW2(FIELD675) add(L"\r\n");
#undef FIELD675
#undef WIDE675
    return len;
}
'''


def make_msg(op, body_len, fill=0xAA):
    hdr = bytearray(128)
    struct.pack_into("<I", hdr, 0, body_len)
    hdr[4] = op & 0xff
    return bytes(hdr) + bytes([fill]) * body_len


class ArmUnit:
    BASE = 0x10000
    CMD = 0x50000
    DATA = 0x60000
    STACK = 0x90000
    STOP = 0x0ffffffc

    def __init__(self, source, extra_flags=()):
        self._tmp = tempfile.TemporaryDirectory()
        td = Path(self._tmp.name)
        src = td / "unit.c"
        obj = td / "unit.o"
        elf = td / "unit.elf"
        src.write_text(source, encoding="utf-8")
        build.compile_arm(src, obj, "-I", str(ROOT / "net633"), *extra_flags)
        subprocess.run(
            [str(build.zig), "ld.lld", "-Ttext", hex(self.BASE), "-e", "dispatch", "-o", str(elf), str(obj)],
            check=True,
        )
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.mem_map(0x10000, 0x90000)
        with elf.open("rb") as f:
            ef = ELFFile(f)
            for seg in ef.iter_segments():
                if seg["p_type"] == "PT_LOAD":
                    self.uc.mem_write(seg["p_vaddr"], seg.data())
            symtab = ef.get_section_by_name(".symtab")
            self.entry = next(s["st_value"] for s in symtab.iter_symbols() if s.name == "dispatch")

    def close(self):
        self._tmp.cleanup()

    def call(self, *args):
        padded = list(args) + [0] * (8 - len(args))
        self.uc.mem_write(self.CMD, struct.pack("<8I", *padded))
        self.uc.reg_write(UC_ARM_REG_SP, self.STACK)
        self.uc.reg_write(UC_ARM_REG_LR, self.STOP)
        self.uc.reg_write(UC_ARM_REG_R0, self.CMD)
        self.uc.emu_start(self.entry, self.STOP)
        return self.uc.reg_read(UC_ARM_REG_R0)


class ArmTimelineRunner(ArmUnit):
    def __init__(self):
        super().__init__(HARNESS_C)

    def reset(self, epoch_ms=0):
        return self.call(0, epoch_ms & 0xffffffff)

    def ctrl_stage(self, stage, now_ms):
        self.call(1, stage, now_ms & 0xffffffff)

    def ctrl_end(self, kind, now_ms):
        self.call(2, kind, now_ms & 0xffffffff)

    def scr_accept(self, pcb, now_ms):
        self.call(3, pcb, now_ms & 0xffffffff)

    def scr_segment(self, pcb, data, now_ms):
        self.uc.mem_write(self.DATA, data)
        self.call(4, pcb, self.DATA, len(data), now_ms & 0xffffffff)

    def scr_eof(self, pcb, now_ms):
        self.call(5, pcb, now_ms & 0xffffffff)

    def scr_err(self, pcb, now_ms):
        self.call(6, pcb, now_ms & 0xffffffff)

    def usb_stop_request(self, usb_in_pending):
        self.call(11, 1 if usb_in_pending else 0)

    def stop(self, usb_in_pending, now_ms):
        self.call(7, 1 if usb_in_pending else 0, now_ms & 0xffffffff)

    def usb_in_done(self, has_data, now_ms, *, on_stop=False):
        self.call(8, 1 if has_data else 0, 1 if on_stop else 0, now_ms & 0xffffffff)

    def s674(self):
        return {name: self.call(9, i) for i, name in enumerate(S674_FIELDS)}

    def t675(self):
        return {name: self.call(10, i) for i, name in enumerate(T675_FIELDS)}


def extract_pump633_block():
    text = (ROOT / "net633/port.c").read_text(encoding="utf-8")
    start = text.index("typedef struct {\n    U reserved[29];")
    end = text.index("#else\n    if(pending){", start)
    return text[start:end] + "#endif\n}\n"


def extract_port_cb675():
    text = (ROOT / "net633/port.c").read_text(encoding="utf-8")
    e_start = text.index("static void scr_err675(")
    e_end = text.index("#else\nstatic void scr_err674(", e_start)
    r_start = text.index("static err_t scr_recv670(")
    r_end = text.index("static void ntp_recv670(", r_start)
    return text[e_start:e_end] + "\n" + text[r_start:r_end]


def synth_675_report(s674, t675, *, setup1=1, record=1, setup2=1,
                     rule_absent=1, cleanup_code=0, dll_removed=1,
                     wipe46=1, dll_wiped=1, pre_wiped=1, extra_polls=0):
    lines = [
        report675.HEADER,
        "lwMac=1 lwSyn7000=1 lwStage=4 lwAccepted=1 lwBytes=1000 lwClosed=0 lwErrors=1 lwRxBlocks=91 lwStartRetry=0 lwErr=0 lwMs=60023",
        "lwTFlags=31 lwTReady=15 lwTBootMs=881 lwTReadyMs=881 lwTStartAtMs=1884 lwTStartDoneMs=1900 lwTPumpMs=881 lwTInMs=1200",
        "lwTSaMs=1500 lwTAcceptedMs=2088 lwTDataMs=3306 lwTClosedMs=0 lwTPreFirstMs=0 lwTPreIdMs=0 lwTMaxGap=100 lwTPumpCalls=5000 lwTInSubmits=92",
        f"lwTPoll={extra_polls} lwTPollMsg=0 lwTPollTimeout={extra_polls} lwTPollError=0 lwTPollStored=0 lwTPollMore=0",
        f"trace666Polls={extra_polls} trace666Sends=1 trace666Lost=0",
    ]
    for i in range(extra_polls):
        lines.append(f"P66 {900 + i * 50} 1 0")
    lines.append("S66 1884 1 0")
    lines.append("trace668Starts=1 trace668Lost=0 trace668LastCtrlAt=0 trace668Nd=0 trace668NdLost=0")
    lines.append("A68 " + " ".join(f"{k}={v}" for k, v in zip(link668.A_FIELDS, [1884, 1, 0] + [0] * (len(link668.A_FIELDS) - 3))))
    lines.extend([
        "lwS645Armed=1 lwS645Svc=1 lwS645InMs=0 lwS645MaxNoIn=59995 lwS645OutTo=0 lwS645OutStop=0 lwS645InTo=0 lwS645InStop=1 lwS645OutMaxMs=10 lwS645PollMs=1 lwS645MaxPoll=5",
        f"lwN670MfiCertLen=600 lwN670SapBodyLen=100 lwN670EncRespErr=0 lwN670Setup1Seen={setup1} lwN670Setup2Seen={setup2} lwN670RecordSeen={record} lwN670CommandSeen=3 lwN670FeedbackSeen=3",
        f"lwN670TeardownSeen=0 lwN670OtherRtspSeen=0 lwN670EvAccepted=1 lwN670EvRxBytes=0 lwN670NtpRx=0 lwN670NtpTx=0 lwN670ScrAccepted={s674['Accepts']} lwN670ScrRxBytes={s674['RxBytes']}",
    ])
    for row in report674._ROWS[9:13]:
        lines.append(" ".join(f"{k}={s674[k[6:]]}" for k in row))
    for row in report675._T675_ROWS:
        lines.append(" ".join(f"{k}={t675[k[6:]]}" for k in row))
    lines.extend([
        f"wipe46={wipe46} dllWiped={dll_wiped} preWiped={pre_wiped} muxConns=0 muxTx=0 muxRx=0 muxReads=0 partialAcks=0",
        f"RuleAbsent={rule_absent} cleanupCode={cleanup_code}",
        f"dllRemoved={dll_removed}",
        "[END]",
    ])
    return "\r\n".join(lines) + "\r\n"


class TestTimeline675(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arm = ArmTimelineRunner()
        pump_src = PUMP_HARNESS_TEMPLATE.replace("@PUMP633_VERBATIM@", extract_pump633_block())
        cls.pump674 = ArmUnit(pump_src, extra_flags=("-DNET673", "-DNET640", "-DNET645", "-Wno-unused-variable", "-Wno-unused-function"))
        cls.pump675 = ArmUnit(pump_src, extra_flags=("-DNET673", "-DNET640", "-DNET645", "-DNET675", "-Wno-unused-variable", "-Wno-unused-function"))
        cb_src = PORT_CB_HARNESS_TEMPLATE.replace("@PORT_CB675@", extract_port_cb675())
        cls.cb675 = ArmUnit(cb_src, extra_flags=("-DNET673", "-DNET674", "-DNET675", "-Wno-unused-function"))

    @classmethod
    def tearDownClass(cls):
        cls.arm.close()
        cls.pump674.close()
        cls.pump675.close()
        cls.cb675.close()

    def test_01_ctrl_rst_then_screen_bytes_qh65_pattern(self):
        """Control RST followed by screen bytes: never counts as screen error; records post-RST bytes and partial op."""
        self.assertEqual(self.arm.reset(0), 22)
        self.arm.ctrl_stage(0, 12000)
        self.arm.ctrl_stage(1, 15000)
        self.arm.ctrl_stage(2, 18000)
        self.arm.scr_accept(0x100, 18566)
        self.arm.usb_in_done(True, 19822)
        self.arm.scr_segment(0x100, make_msg(1, 300), 19822)
        self.arm.usb_in_done(True, 25571)
        self.arm.scr_segment(0x100, make_msg(0, 11800), 25571)
        self.arm.ctrl_end(2, 34709)
        self.arm.usb_in_done(True, 37000)
        self.arm.scr_segment(0x100, make_msg(0, 11930), 37000)
        partial_full = make_msg(0, 10196)
        self.arm.scr_segment(0x100, partial_full[:128 + 4000], 39500)
        self.arm.usb_in_done(True, 40884)
        self.arm.scr_segment(0x100, partial_full[128 + 4000:128 + 8752], 40884)
        self.arm.usb_in_done(False, 50000)
        self.arm.usb_stop_request(True)
        self.arm.stop(False, 59995)

        s = self.arm.s674()
        t = self.arm.t675()

        self.assertEqual(s["ErrCount"], 0)
        self.assertEqual(t["CtrlEndKind"], 2)
        self.assertEqual(t["CtrlEndMs"], 34709)
        self.assertEqual(t["ScrPostCtrlEndBytes"], 12058 + 8880)
        self.assertEqual(t["ScrMaxRxGapMs"], 11429)
        self.assertEqual(t["PartialOp"], 2)
        self.assertEqual(t["PartialStartMs"], 39500)
        self.assertEqual(t["UsbInPending673"], 1)  # Latched before stop633(0)!
        self.assertEqual(t["UsbInDoneCount"], 5)
        self.assertEqual(t["UsbInDataCount"], 4)

        txt = synth_675_report(s, t)
        self.assertEqual(pair_check.assess(txt), report675.VERDICT)
        det = pair_check._assess(txt, details673=True)
        self.assertIn("usbIn675 pending=1 stopLatch=NORMAL doneOnStop=0 doneCount=5 dataCount=4 lastDoneMs=50000 lastDataMs=40884", det)

    def test_02_screen_eof_only_and_partial_hdr_classes(self):
        for hdr_bytes, op, expected_pop in (
            (b"\x10\x00\x00", 0, 1),
            (make_msg(1, 64)[:10], 1, 3),
            (make_msg(2, 0)[:10], 2, 4),
            (make_msg(9, 12)[:10], 9, 5),
        ):
            self.arm.reset(1000)
            self.arm.scr_accept(0x200, 2000)
            self.arm.scr_segment(0x200, hdr_bytes, 2500)
            self.arm.scr_eof(0x200, 3000)
            self.arm.stop(False, 5000)
            s, t = self.arm.s674(), self.arm.t675()
            self.assertEqual(t["PartialOp"], expected_pop)
            self.assertEqual(t["PartialStartMs"], 1500)
            self.assertEqual(t["ScrStopMs"], 2000)
            txt = synth_675_report(s, t, setup1=0, record=0, setup2=0)
            self.assertEqual(pair_check.assess(txt), report675.VERDICT)

    def test_03_no_accept_qh66_pattern(self):
        self.arm.reset(500)
        self.arm.ctrl_stage(0, 14000)
        self.arm.ctrl_stage(1, 18000)
        self.arm.usb_in_done(True, 59600)
        self.arm.usb_stop_request(True)
        self.arm.stop(False, 60000)
        s, t = self.arm.s674(), self.arm.t675()
        self.assertEqual(s["Accepts"], 0)
        self.assertEqual(t["UsbInPending673"], 1)
        txt = synth_675_report(s, t, setup1=1, record=1, setup2=0)
        self.assertEqual(pair_check.assess(txt), report675.VERDICT)

    def test_04_nonzero_wraparound_clock_origin(self):
        epoch = 0xfffffff0
        self.arm.reset(epoch)
        self.arm.ctrl_stage(0, 0xfffffff8)
        self.arm.scr_accept(0x300, 0x00000010)
        self.arm.scr_segment(0x300, make_msg(0, 100), 0x00000030)
        self.arm.stop(False, 0x00000100)
        s, t = self.arm.s674(), self.arm.t675()
        self.assertEqual(t["Setup1Ms"], 8)
        self.assertEqual(t["ScrAcceptMs"], 32)
        self.assertEqual(t["ScrFirstCandMs"], 64)
        self.assertEqual(t["ScrStopMs"], 272)
        txt = synth_675_report(s, t, setup1=1, record=0, setup2=0)
        self.assertEqual(pair_check.assess(txt), report675.VERDICT)

    def test_05_reconnect_resets_gap_and_partial(self):
        self.arm.reset(0)
        self.arm.scr_accept(0x400, 1000)
        self.arm.scr_segment(0x400, make_msg(0, 200)[:150], 1100)
        self.arm.scr_eof(0x400, 1200)
        self.arm.scr_accept(0x401, 21200)
        self.arm.scr_segment(0x401, make_msg(0, 200), 21300)
        self.arm.scr_segment(0x401, make_msg(0, 200), 21600)
        self.arm.stop(False, 25000)
        s, t = self.arm.s674(), self.arm.t675()
        self.assertEqual(s["Reconnects"], 1)
        self.assertEqual(t["ScrMaxRxGapMs"], 300)
        txt = synth_675_report(s, t, setup1=0, record=0, setup2=0)
        self.assertEqual(pair_check.assess(txt), report675.VERDICT)
        # Multi-connection: gap exceeding (ScrLastRxMs - ScrAcceptMs) must be rejected
        bad_multi = synth_675_report(s, dict(t, ScrMaxRxGapMs=25000), setup1=0, record=0, setup2=0)
        self.assertEqual(pair_check.assess(bad_multi), "SD675_INCONSISTENT")

    def test_06_multi_segment_coalescing_partial_start_latch(self):
        self.arm.reset(0)
        self.arm.scr_accept(0x500, 1000)
        m1 = make_msg(0, 64)
        m2 = make_msg(1, 200)
        self.arm.scr_segment(0x500, m1[:3], 1100)
        self.assertEqual(self.arm.t675()["PartialOp"], 1)
        self.assertEqual(self.arm.t675()["PartialStartMs"], 1100)
        self.arm.scr_segment(0x500, m1[3:] + m2[:140], 1500)
        t = self.arm.t675()
        self.assertEqual(t["PartialOp"], 3)
        self.assertEqual(t["PartialStartMs"], 1500)
        self.arm.scr_segment(0x500, m2[140:200], 1800)
        self.assertEqual(self.arm.t675()["PartialStartMs"], 1500)

    def test_07_contradictions_and_mixed_report_rejected(self):
        self.arm.reset(0)
        self.arm.ctrl_stage(0, 1000)
        self.arm.scr_accept(0x600, 2000)
        self.arm.scr_segment(0x600, make_msg(0, 100), 2500)
        self.arm.stop(False, 5000)
        s, t = self.arm.s674(), self.arm.t675()

        self.assertEqual(pair_check.assess(synth_675_report(s, dict(t, ScrStopMs=5001), setup1=1, record=0, setup2=0)),
                         "SD675_INCONSISTENT")
        self.assertEqual(pair_check.assess(synth_675_report(s, dict(t, UsbInDoneCount=1, UsbInDataCount=2, Flags=t["Flags"] | (1 << 10) | (1 << 11)), setup1=1, record=0, setup2=0)),
                         "SD675_INCONSISTENT")
        mixed = synth_675_report(s, t, setup1=1, record=0, setup2=0).replace(report675.HEADER, report674.HEADER, 1)
        self.assertEqual(pair_check.assess(mixed), "MIXED_REPORT")
        self.assertEqual(pair_check.assess(synth_675_report(s, t, setup1=1, record=0, setup2=0, cleanup_code=1)), "CLEANUP")
        self.assertEqual(pair_check.assess(synth_675_report(s, t, setup1=1, record=0, setup2=0, wipe46=0)), "WIPE")

    def test_08_real_car_reports_backward_compat(self):
        qh65 = (ROOT / "release/SD674_R1/CEProbe/QH65.TXT").read_bytes().decode("utf-16")
        qh66 = (ROOT / "release/SD674_R1/CEProbe/QH66.TXT").read_bytes().decode("utf-16")
        qh64 = (ROOT / "release/SD673/CEProbe/QH64.TXT").read_bytes().decode("utf-16")

        d65 = pair_check._assess(qh65, details673=True)
        self.assertTrue(d65.startswith("SD674_SCREEN_METADATA\n"))
        self.assertIn("config=1 videoCand=2", d65)
        self.assertIn("partial=8880", d65)
        self.assertNotIn("partial675", d65)

        d66 = pair_check._assess(qh66, details673=True)
        self.assertTrue(d66.startswith("SD674_SCREEN_METADATA\n"))
        self.assertIn("screen=NO_ACCEPT", d66)
        self.assertNotIn("KEEPALIVE_ONLY", d66)

        d64 = pair_check._assess(qh64, details673=True)
        self.assertTrue(d64.startswith("SD673_METADATA_ONLY\n"))

    def test_09_conservative_capacity_real_formatter(self):
        """Conservative capacity: strip trace + old lwS674 from QH65, backfill max trace666/trace668 + ARM-measured max 674/675."""
        swap = (ROOT / "probe/swap.c").read_text(encoding="utf-8")
        start = swap.index("#ifdef NEXT666", swap.index("#define VIDEO\n"))
        end = swap.index('#include "ui.h"', start)
        fmt = swap[start:end]
        self.assertIn("#define LIMIT 40960", fmt)

        fmt_vm = ArmUnit(FMT675_HARNESS_TEMPLATE.replace("@FORMATTER@", fmt), extra_flags=("-DNEXT666",))
        try:
            max_s674 = fmt_vm.call(0)
            max_t675 = fmt_vm.call(1)
        finally:
            fmt_vm.close()
        self.assertEqual(max_s674, 887)

        qh65_text = (ROOT / "release/SD674_R1/CEProbe/QH65.TXT").read_bytes().decode("utf-16")
        qh65_lines = qh65_text.splitlines(keepends=True)
        stripped = [
            l for l in qh65_lines
            if not l.startswith(("trace666", "P66 ", "S66 ", "trace668", "A68 ", "N68 ", "lwS674"))
        ]
        # Verify cleanup and unique [END] are preserved in the stripped ordinary baseline
        self.assertEqual(sum(l.strip() == "[END]" for l in stripped), 1)
        self.assertTrue(any(l.startswith("RuleAbsent=") for l in stripped))
        self.assertTrue(any(l.startswith("dllRemoved=") for l in stripped))

        ordinary_base = sum(len(l) for l in stripped)
        header_delta = len(report675.HEADER) - len(qh65_lines[0].rstrip("\r\n"))
        max_t666 = (
            len("trace666Polls=4294967295 trace666Sends=4294967295 trace666Lost=4294967295\r\n")
            + 240 * len("P66 4294967295 65535 65535\r\n")
            + 243 * len("S66 4294967295 5 4294967295\r\n")
        )
        max_t668 = (
            len("trace668Starts=4 trace668Lost=4294967295 trace668LastCtrlAt=4294967295 trace668Nd=8 trace668NdLost=4294967295\r\n")
            + 4 * len("A68 " + " ".join(f"{k}=4294967295" for k in link668.A_FIELDS) + "\r\n")
            + 8 * len("N68 " + " ".join(f"{k}=4294967295" for k in link668.N_FIELDS) + "\r\n")
        )
        total = ordinary_base + header_delta + max_t666 + max_t668 + max_s674 + max_t675
        print(
            f"CAP675 ordinary_qh65_base={ordinary_base} header_delta={header_delta} "
            f"max_t666={max_t666} max_t668={max_t668} max_s674={max_s674} max_t675={max_t675} "
            f"total={total}/40959 margin={40959 - total}"
        )
        self.assertLess(total, 40959)

    def test_10_compile_port_c_with_net675(self):
        src, _ = dependencies()
        flags = ["-ffunction-sections", "-fdata-sections", *NETFLAGS674, "-DNET675",
                 "-I", "net633", "-I", "net632", "-I", str(src / "include"),
                 "-DNET649", "-DNET651"]
        with tempfile.TemporaryDirectory() as td:
            obj = Path(td) / "port675.o"
            build.compile_arm(ROOT / "net633/port.c", obj, *flags)
            self.assertTrue(obj.exists() and obj.stat().st_size > 0)

    def test_11_r1_three_counterexamples_same_ms_and_wrap(self):
        """Main model R1 counterexamples must be rejected; legal same-ms & wraparound must pass."""
        self.arm.reset(500)
        self.arm.scr_accept(1, 1000)
        self.arm.ctrl_end(2, 1300)
        self.arm.scr_segment(1, make_msg(0, 40), 1400)
        self.arm.usb_in_done(True, 1400)
        self.arm.usb_in_done(False, 1450)
        self.arm.stop(False, 2000)
        s, t = self.arm.s674(), self.arm.t675()

        self.assertEqual(t["CtrlEndMs"], 800)
        self.assertEqual(t["ScrLastRxMs"], 900)
        self.assertEqual(t["ScrPostCtrlEndBytes"], 168)
        self.assertEqual((t["UsbInDoneCount"], t["UsbInDataCount"]), (2, 1))
        base = synth_675_report(s, t, setup1=0, record=0, setup2=0)
        self.assertEqual(pair_check.assess(base), report675.VERDICT)

        # CE1: CtrlEndMs=1200 > ScrLastRxMs=900 while ScrPostCtrlEndBytes=168 > 0
        ce1 = synth_675_report(s, dict(t, CtrlEndMs=1200), setup1=0, record=0, setup2=0)
        self.assertIn("t675-post-ctrl-after-last-rx", pair_check._assess(ce1, details673=True))

        # CE2: ScrMaxRxGapMs=50000 > single-connection rx span (0)
        ce2 = synth_675_report(s, dict(t, ScrMaxRxGapMs=50000), setup1=0, record=0, setup2=0)
        self.assertIn("t675-max-gap-exceeds-rx-span", pair_check._assess(ce2, details673=True))

        # CE3: ScrPostCtrlEndBytes=0 & cleared flag while CtrlEndMs=800 < ScrLastRxMs=900
        ce3 = synth_675_report(s, dict(t, ScrPostCtrlEndBytes=0, Flags=t["Flags"] & ~(1 << 12)), setup1=0, record=0, setup2=0)
        self.assertIn("t675-ctrl-end-before-last-rx-no-post-bytes", pair_check._assess(ce3, details673=True))

        # Legal same-ms (1): scr_segment THEN ctrl_end at 1400 -> CtrlEndMs==ScrLastRxMs==900, post=0
        self.arm.reset(500)
        self.arm.scr_accept(1, 1000)
        self.arm.scr_segment(1, make_msg(0, 40), 1400)
        self.arm.ctrl_end(2, 1400)
        self.arm.stop(False, 2000)
        s1, t1 = self.arm.s674(), self.arm.t675()
        self.assertEqual((t1["CtrlEndMs"], t1["ScrLastRxMs"], t1["ScrPostCtrlEndBytes"]), (900, 900, 0))
        self.assertEqual(pair_check.assess(synth_675_report(s1, t1, setup1=0, record=0, setup2=0)), report675.VERDICT)

        # Legal same-ms (2): ctrl_end THEN scr_segment at 1400 -> CtrlEndMs==ScrLastRxMs==900, post=168
        self.arm.reset(500)
        self.arm.scr_accept(1, 1000)
        self.arm.ctrl_end(2, 1400)
        self.arm.scr_segment(1, make_msg(0, 40), 1400)
        self.arm.stop(False, 2000)
        s2, t2 = self.arm.s674(), self.arm.t675()
        self.assertEqual((t2["CtrlEndMs"], t2["ScrLastRxMs"], t2["ScrPostCtrlEndBytes"]), (900, 900, 168))
        self.assertEqual(pair_check.assess(synth_675_report(s2, t2, setup1=0, record=0, setup2=0)), report675.VERDICT)

        # Wraparound clock origin across 0xffffffff -> 0 with same-ms event
        self.arm.reset(0xfffffe00)
        self.arm.scr_accept(1, 0xffffff00)
        self.arm.ctrl_end(2, 0x00000010)
        self.arm.scr_segment(1, make_msg(0, 40), 0x00000010)
        self.arm.stop(False, 0x00000100)
        s3, t3 = self.arm.s674(), self.arm.t675()
        self.assertEqual((t3["CtrlEndMs"], t3["ScrLastRxMs"], t3["ScrPostCtrlEndBytes"]), (0x210, 0x210, 168))
        self.assertEqual(pair_check.assess(synth_675_report(s3, t3, setup1=0, record=0, setup2=0)), report675.VERDICT)

    def _run_pump_pair(self, script_fn):
        """Run identical mock USB script on verbatim 6.74 vs 6.75 pump633; assert identical USB call order."""
        logs = []
        res675 = None
        for vm in (self.pump674, self.pump675):
            vm.call(0, 1000)  # reset(epoch=1000)
            script_fn(vm)
            n = vm.call(6)
            log = [(vm.call(7, i), vm.call(8, i)) for i in range(n)]
            logs.append(log)
            if vm is self.pump675:
                res675 = {name: vm.call(5, i) for i, name in enumerate(T675_FIELDS)}
                res675["_state"] = vm.call(9)
                res675["_inStopCancel"] = vm.call(10)
        self.assertEqual(logs[0], logs[1], "6.75 must not add or reorder any USB calls")
        return res675, logs[1]

    def test_12_real_pump633_usb_in_latch_and_order(self):
        """Exercise verbatim pump633 IN/stop branches on ARMv4T across all 7 required USB scenarios."""
        # (a) Pending IN cancelled on normal stop -> pending=1, NORMAL latch, done=0, data=0
        def s_pending_cancel(vm):
            vm.call(1, 0, 0)  # complete=0 on first stop
            vm.call(1, 1, 1)  # complete=1 after abort
            self.assertEqual(vm.call(4, 1000, 0), 0)  # submits IN (h=100)
            self.assertEqual(vm.call(4, 1500, 1), 2)  # stop -> abort -> complete -> release -> stop633
        r, log = self._run_pump_pair(s_pending_cancel)
        self.assertEqual(r["UsbInPending673"], 1)
        self.assertTrue(r["Flags"] & (1 << 13))
        self.assertFalse(r["Flags"] & (1 << 14))
        self.assertFalse(r["Flags"] & (1 << 15))
        self.assertEqual((r["UsbInDoneCount"], r["UsbInDataCount"], r["_inStopCancel"]), (0, 0, 1))

        # (b) No pending IN on normal stop -> pending=0, NORMAL latch
        def s_no_pending(vm):
            self.assertEqual(vm.call(4, 1000, 1), 2)  # stop before any bulk submit
        r, _ = self._run_pump_pair(s_no_pending)
        self.assertEqual(r["UsbInPending673"], 0)
        self.assertTrue(r["Flags"] & (1 << 13))
        self.assertFalse(r["Flags"] & (1 << 14))

        # (c) Repeated stop=1 pumps: pending stays latched=1 across abort wait and stop633
        def s_repeated_stop(vm):
            vm.call(1, 0, 0)  # 1st stop: not done
            vm.call(1, 1, 0)  # 1st stop after abort: still not done
            vm.call(1, 2, 0)  # 2nd stop: done=0
            vm.call(1, 3, 1)  # 2nd stop: inCancelling673 && complete()=1 -> release -> stop633
            self.assertEqual(vm.call(4, 1000, 0), 0)  # submits IN
            self.assertEqual(vm.call(4, 1200, 1), 0)  # 1st stop: aborts, still pending
            self.assertEqual(vm.call(4, 1300, 1), 2)  # 2nd stop: releases -> stop633
        r, _ = self._run_pump_pair(s_repeated_stop)
        self.assertEqual(r["UsbInPending673"], 1)
        self.assertTrue(r["Flags"] & (1 << 13))
        self.assertFalse(r["Flags"] & (1 << 14))
        self.assertEqual((r["UsbInDoneCount"], r["UsbInDataCount"]), (0, 0))

        # (d) Normal IN transfer already completed right on first stop=1 -> pending=1, done=1, data=1, doneOnStop=1
        def s_done_on_stop(vm):
            vm.call(1, 0, 1)  # complete=1 right on first stop!
            vm.call(2, 0, 512, 0)  # status: 512B, err=0
            self.assertEqual(vm.call(4, 1000, 0), 0)  # submits IN
            self.assertEqual(vm.call(4, 1500, 1), 2)  # stop sees done=1 -> status -> release -> stop633
        r, _ = self._run_pump_pair(s_done_on_stop)
        self.assertEqual(r["UsbInPending673"], 1)
        self.assertTrue(r["Flags"] & (1 << 13))
        self.assertTrue(r["Flags"] & (1 << 15))  # T675_F_USB_DONE_ON_STOP
        self.assertEqual((r["UsbInDoneCount"], r["UsbInDataCount"], r["_inStopCancel"]), (1, 1, 0))

        # (e) Non-empty + zero-length + failed (abnormal direct stop633)
        def s_data_zero_fail(vm):
            vm.call(1, 0, 1); vm.call(2, 0, 512, 0)  # non-empty at t=1100
            vm.call(1, 1, 1); vm.call(2, 1, 0, 0)    # zero-length at t=1200
            vm.call(1, 2, 1); vm.call(2, 2, 0, 1)    # error=1 at t=1300 -> direct stop633!
            self.assertEqual(vm.call(4, 1000, 0), 0)
            self.assertEqual(vm.call(4, 1100, 0), 0)
            self.assertEqual(vm.call(4, 1200, 0), 0)
            self.assertEqual(vm.call(4, 1300, 0), (-3) & 0xffffffff)
        r, _ = self._run_pump_pair(s_data_zero_fail)
        self.assertEqual(r["UsbInPending673"], 0)
        self.assertTrue(r["Flags"] & (1 << 13))
        self.assertTrue(r["Flags"] & (1 << 14))  # T675_F_USB_STOP_DIRECT
        self.assertEqual((r["UsbInDoneCount"], r["UsbInDataCount"]), (3, 1))
        self.assertEqual((r["UsbLastInDataMs"], r["UsbLastInDoneMs"]), (100, 300))

    def test_13_real_port_callbacks_to_report675(self):
        """End-to-end: verbatim net633/port.c scr_accept670/scr_recv670 -> synth_675_report -> pair_check."""
        self.cb675.call(0, 1000)  # epoch=1000
        self.cb675.call(1, 0x77, 1500)  # accept at rel 500
        self.cb675.call(3, 1800, 2)  # ctrl RST at rel 800
        msg = make_msg(0, 100)  # 228B split across 2 pbuf nodes (100 + 128)
        self.cb675.uc.mem_write(self.cb675.DATA, msg[:100])
        self.cb675.uc.mem_write(self.cb675.DATA + 256, msg[100:])
        self.cb675.call(2, self.cb675.DATA, 100, self.cb675.DATA + 256, 128, 1900)
        self.cb675.call(4, 2500)  # stop at rel 1500

        s = {name: self.cb675.call(5, i) for i, name in enumerate(S674_FIELDS)}
        t = {name: self.cb675.call(6, i) for i, name in enumerate(T675_FIELDS)}
        txt = synth_675_report(s, t, setup1=0, record=0, setup2=0)
        det = pair_check._assess(txt, details673=True)
        self.assertTrue(det.startswith("SD675_TIMELINE_METADATA\n"))
        self.assertIn("ctrlEnd=RST ctrlEndMs=800 scrAcceptMs=500 scrFirstCandMs=900 scrLastCandMs=900 scrLastRxMs=900 scrStopMs=1500 scrPostCtrlEndBytes=228", det)
        self.assertIn("usbIn675 pending=1 stopLatch=NORMAL", det)

    def test_14_r2_delayed_cancel_never_counts_as_done(self):
        """R2: Delayed cancel completion ([0,0,1], [0,0,0,1], repeated wait, post-normal-IN) must never count as normal completion."""
        # (1) [0,0,1] vs [0,0,0,1]: both enter cancel on first stop=1 and must yield identical 675 timeline stats
        r_by_seq = {}
        for seq in ((0, 0, 1), (0, 0, 0, 1)):
            def run_cancel(vm, seq=seq):
                for idx, val in enumerate(seq):
                    vm.call(1, idx, val)
                vm.call(2, 0, 0, 1)
                self.assertEqual(vm.call(4, 1000, 0), 0)
                self.assertEqual(vm.call(4, 1200, 1), 0)
                self.assertEqual(vm.call(4, 1300, 1), 2)
            r, _ = self._run_pump_pair(run_cancel)
            r_by_seq[seq] = r
            self.assertEqual(r["UsbInPending673"], 1)
            self.assertEqual((r["UsbInDoneCount"], r["UsbInDataCount"]), (0, 0))
            self.assertEqual((r["UsbLastInDoneMs"], r["UsbLastInDataMs"]), (0, 0))
            self.assertTrue(r["Flags"] & (1 << 13))   # T675_F_USB_STOP_LATCHED
            self.assertFalse(r["Flags"] & (1 << 14))  # !T675_F_USB_STOP_DIRECT
            self.assertFalse(r["Flags"] & (1 << 15))  # !T675_F_USB_DONE_ON_STOP
            self.assertFalse(r["Flags"] & (1 << 10))  # !T675_F_USB_DONE
            self.assertFalse(r["Flags"] & (1 << 11))  # !T675_F_USB_DATA
        for k in T675_FIELDS:
            self.assertEqual(r_by_seq[(0, 0, 1)][k], r_by_seq[(0, 0, 0, 1)][k], f"mismatch on {k}")

        # (2) Prior normal non-empty IN at t=1100 (512B), then delayed cancel [0,0,1] returning 256B err=0 at t=1300:
        #     old LastInDoneMs/LastInDataMs (100ms) and counts (1/1) must NOT be overwritten, doneOnStop=0.
        def run_prior_then_delayed_cancel(vm):
            vm.call(1, 0, 1); vm.call(2, 0, 512, 0)  # t=1100 normal non-empty IN (rel=100ms)
            vm.call(1, 1, 0)                          # t=1200 1st stop: complete=0 -> abort
            vm.call(1, 2, 0)                          # t=1200 1st stop after abort: complete=0
            vm.call(1, 3, 1); vm.call(2, 1, 256, 0)  # t=1300 2nd stop: delayed cancel returns 256B, err=0
            self.assertEqual(vm.call(4, 1000, 0), 0)  # submits IN #1
            self.assertEqual(vm.call(4, 1100, 0), 0)  # completes IN #1 (512B) & submits IN #2
            self.assertEqual(vm.call(4, 1200, 1), 0)  # 1st stop: aborts IN #2
            self.assertEqual(vm.call(4, 1300, 1), 2)  # 2nd stop: delayed cancel releases IN #2 -> stop633
        r2, _ = self._run_pump_pair(run_prior_then_delayed_cancel)
        self.assertEqual(r2["UsbInPending673"], 1)
        self.assertEqual((r2["UsbInDoneCount"], r2["UsbInDataCount"]), (1, 1))
        self.assertEqual((r2["UsbLastInDoneMs"], r2["UsbLastInDataMs"]), (100, 100))
        self.assertTrue(r2["Flags"] & (1 << 13))
        self.assertFalse(r2["Flags"] & (1 << 14))
        self.assertFalse(r2["Flags"] & (1 << 15))

        # Verify PC parser accepts the report and prints expected usbIn675 summary
        s0 = {k: 0 for k in S674_FIELDS}
        t0 = {k: r2[k] for k in T675_FIELDS}
        txt = synth_675_report(s0, t0, setup1=0, record=0, setup2=0)
        det = pair_check._assess(txt, details673=True)
        self.assertTrue(det.startswith("SD675_TIMELINE_METADATA\n"), det)
        self.assertIn("usbIn675 pending=1 stopLatch=NORMAL doneOnStop=0 doneCount=1 dataCount=1 lastDoneMs=100 lastDataMs=100", det)

        # (3) Repeated stop wait across 3 stop=1 pumps ([0,0,0,0,1]) -> still pending=1, 0/0, doneOnStop=0
        def run_repeated_wait(vm):
            for idx, val in enumerate((0, 0, 0, 0, 1)):
                vm.call(1, idx, val)
            vm.call(2, 0, 128, 0)
            self.assertEqual(vm.call(4, 1000, 0), 0)
            self.assertEqual(vm.call(4, 1200, 1), 0)
            self.assertEqual(vm.call(4, 1300, 1), 0)
            self.assertEqual(vm.call(4, 1400, 1), 2)
        r3, _ = self._run_pump_pair(run_repeated_wait)
        self.assertEqual(r3["UsbInPending673"], 1)
        self.assertEqual((r3["UsbInDoneCount"], r3["UsbInDataCount"]), (0, 0))
        self.assertFalse(r3["Flags"] & (1 << 15))

        # (4) First stop=1 coinciding with normal completion ([1] at t=1500, 512B) -> still counts with doneOnStop=1
        def run_first_stop_normal(vm):
            vm.call(1, 0, 1)
            vm.call(2, 0, 512, 0)
            self.assertEqual(vm.call(4, 1000, 0), 0)
            self.assertEqual(vm.call(4, 1500, 1), 2)
        r4, _ = self._run_pump_pair(run_first_stop_normal)
        self.assertEqual(r4["UsbInPending673"], 1)
        self.assertEqual((r4["UsbInDoneCount"], r4["UsbInDataCount"]), (1, 1))
        self.assertTrue(r4["Flags"] & (1 << 15))


if __name__ == "__main__":
    unittest.main()
