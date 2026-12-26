"""Offline verification for 6.74 R1 passive screen-channel metadata observation.
Compiles and executes the actual ARMv4T C implementation (net633/screen674.h),
the verbatim old (6.73) vs new (6.74 R1) screen callbacks from net633/port.c,
and the real UTF-16 report formatter from probe/swap.c via build.compile_arm + Unicorn.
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
from build_sd665 import arm_profile
from driver.iphone import link668, pair_check, report674

ROOT = Path(__file__).resolve().parent

FIELDS = [
    "Accepts", "Reconnects", "ConcurrentAccepts", "PeerEofCount", "ErrCount",
    "OversizeCount", "StopReason", "StateAt10s",
    "RxBytes", "CompleteWireBytes", "PartialBytes", "UnclassifiedBytes",
    "PartialKind", "PartialExpected", "PartialHdrBytes", "PartialBodyBytes",
    "KeepaliveMsgs", "ConfigMsgs", "VideoCandMsgs", "EmptyVideoMsgs",
    "NonEmptyKeepaliveMsgs", "UnknownOpMsgs",
    "TimeFlags", "AcceptMs", "FirstRxRelMs", "LastRxRelMs",
    "FirstCfgRelMs", "FirstCandRelMs", "StopRelMs",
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

static Screen674State g;

unsigned dispatch(const unsigned *cmd) {
    switch (cmd[0]) {
    case 0:
        scr674_reset_state(&g);
        return SCREEN674_COUNT;
    case 1:
        scr674_on_accept(&g, (const void*)(uintptr_t)cmd[1], cmd[2]);
        return 0u;
    case 2:
        scr674_on_segment(&g, (const void*)(uintptr_t)cmd[1],
                          (const unsigned char*)(uintptr_t)cmd[2], cmd[3], cmd[4]);
        return 0u;
    case 3:
        scr674_on_eof(&g, (const void*)(uintptr_t)cmd[1], cmd[2]);
        return 0u;
    case 4:
        scr674_on_err(&g, (const void*)(uintptr_t)cmd[1], cmd[2]);
        return 0u;
    case 5:
        scr674_check_10s(&g, cmd[1]);
        return 0u;
    case 6:
        scr674_on_stop(&g, cmd[1]);
        return 0u;
    case 7:
        return cmd[1] < SCREEN674_COUNT ? g.st[cmd[1]] : 0u;
    case 8: {
        const void *id = (const void*)(uintptr_t)cmd[1];
        const unsigned char *buf = (const unsigned char*)(uintptr_t)cmd[2];
        unsigned total = cmd[3];
        const unsigned *chunks = (const unsigned*)(uintptr_t)cmd[4];
        unsigned n_chunks = cmd[5];
        unsigned now = cmd[6];
        unsigned pos = 0u;
        for (unsigned i = 0u; i < n_chunks && pos < total; i++) {
            unsigned sz = chunks[i];
            if (sz > total - pos) sz = total - pos;
            scr674_on_segment(&g, id, buf + pos, sz, now);
            pos += sz;
        }
        if (pos < total)
            scr674_on_segment(&g, id, buf + pos, total - pos, now);
        return 0u;
    }
    default:
        return 0xffffffffu;
    }
}
'''

PORT_HARNESS_TEMPLATE = r'''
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
struct pbuf {
    struct pbuf *next;
    void *payload;
    u16_t tot_len;
    u16_t len;
};

enum { P670_ScrAccepted = 0, P670_ScrRxBytes = 1, P670_COUNT = 2 };
static unsigned st670[P670_COUNT];
static unsigned g_now;
static u32_t sys_now(void) { return g_now; }

/* Legacy lwIP call log (excludes NET674-only tcp_arg/tcp_err so old vs new legacy logs match 1:1) */
static unsigned log_op[512], log_a[512], log_n;
static void log_legacy(unsigned op, unsigned a) {
    if (log_n < 512u) { log_op[log_n] = op; log_a[log_n] = a; log_n++; }
}
static err_t (*reg_recv)(void *, struct tcp_pcb *, struct pbuf *, err_t);
static void (*reg_err)(void *, err_t);
static void *reg_arg;

static void tcp_nagle_disable(struct tcp_pcb *p) { log_legacy(1u, p->id); }
static void tcp_recv(struct tcp_pcb *p, err_t (*fn)(void *, struct tcp_pcb *, struct pbuf *, err_t)) {
    reg_recv = fn; log_legacy(2u, p->id);
}
static void tcp_recved(struct tcp_pcb *p, u16_t len) { (void)p; log_legacy(3u, (unsigned)len); }
static void pbuf_free(struct pbuf *p) { log_legacy(4u, (unsigned)p->tot_len); }
static err_t tcp_close(struct tcp_pcb *p) { log_legacy(5u, p->id); return ERR_OK; }
static void tcp_arg(struct tcp_pcb *p, void *arg) { (void)p; reg_arg = arg; }
static void tcp_err(struct tcp_pcb *p, void (*fn)(void *, err_t)) { (void)p; reg_err = fn; }

#ifdef NET674
#include "screen674.h"
static Screen674State scr674;
#endif

@PORT_CALLBACKS@

static struct tcp_pcb pcbs[4];
static struct pbuf nodes[3];

unsigned dispatch(const unsigned *cmd) {
    switch (cmd[0]) {
    case 0: /* reset */
        memset(st670, 0, sizeof(st670));
        log_n = 0u; g_now = 0u; reg_recv = 0; reg_err = 0; reg_arg = 0;
        for (unsigned i = 0u; i < 4u; i++) pcbs[i].id = i + 1u;
#ifdef NET674
        scr674_reset_state(&scr674);
#endif
        return 0u;
    case 1: /* accept(slot, now) */
        g_now = cmd[2];
        return (unsigned)scr_accept670(0, &pcbs[cmd[1] & 3u], ERR_OK);
    case 2: { /* recv 3-node pbuf chain: (slot, buf_ptr, l0, l1, l2, now) */
        struct tcp_pcb *p = &pcbs[cmd[1] & 3u];
        unsigned char *base = (unsigned char*)(uintptr_t)cmd[2];
        unsigned lens[3] = { cmd[3], cmd[4], cmd[5] };
        g_now = cmd[6];
        unsigned tot = lens[0] + lens[1] + lens[2];
        struct pbuf *head = 0, *prev = 0;
        unsigned off = 0u;
        for (unsigned i = 0u; i < 3u; i++) {
            if (!lens[i]) continue;
            nodes[i].payload = base + off;
            nodes[i].len = (u16_t)lens[i];
            nodes[i].tot_len = (u16_t)(tot - off);
            nodes[i].next = 0;
            if (!head) head = &nodes[i];
            if (prev) prev->next = &nodes[i];
            prev = &nodes[i];
            off += lens[i];
        }
        return (unsigned)reg_recv(reg_arg, p, head, ERR_OK);
    }
    case 3: /* eof(slot, now) */
        g_now = cmd[2];
        return (unsigned)reg_recv(reg_arg, &pcbs[cmd[1] & 3u], 0, ERR_OK);
    case 4: /* err(slot, now) */
        g_now = cmd[2];
        if (reg_err) reg_err(&pcbs[cmd[1] & 3u], ERR_VAL);
        return 0u;
    case 5: /* tick(now) */
        g_now = cmd[1];
#ifdef NET674
        scr674_check_10s(&scr674, g_now);
#endif
        return 0u;
    case 6: /* stop(now) */
        g_now = cmd[1];
#ifdef NET674
        scr674_on_stop(&scr674, g_now);
#endif
        return 0u;
    case 7: return st670[P670_ScrAccepted];
    case 8: return st670[P670_ScrRxBytes];
    case 9: return log_n;
    case 10: return log_op[cmd[1]];
    case 11: return log_a[cmd[1]];
    case 12:
#ifdef NET674
        return cmd[1] < SCREEN674_COUNT ? scr674.st[cmd[1]] : 0u;
#else
        return 0u;
#endif
    default: return 0xffffffffu;
    }
}
'''

FMT_HARNESS_TEMPLATE = r'''
typedef unsigned U;
typedef unsigned short C;
#include "screen674_fields.h"
@FORMATTER@
unsigned dispatch(const unsigned *cmd) {
    (void)cmd;
    len = 0u;
#define WIDE674(value) L##value
#define FIELD674(name) field(L"lwS674" WIDE674(#name) L"=", 0xffffffffu); put(' ');
    SCREEN674_ROW0(FIELD674)
    add(L"\r\n");
    SCREEN674_ROW1(FIELD674)
    add(L"\r\n");
    SCREEN674_ROW2(FIELD674)
    add(L"\r\n");
    SCREEN674_ROW3(FIELD674)
    add(L"\r\n");
#undef FIELD674
#undef WIDE674
    return len;
}
'''

CODE_BASE = 0x10000000
STACK_BASE = 0x40000000
STACK_SIZE = 0x10000
DATA_BASE = 0x50000000
DATA_SIZE = 0x80000
CMD_ADDR = DATA_BASE
PAYLOAD_ADDR = DATA_BASE + 0x1000
CHUNKS_ADDR = DATA_BASE + 0x20000


def extract_port_callbacks(path: Path, *, include_err: bool) -> str:
    text = path.read_text(encoding="utf-8")
    if include_err:
        err_start = text.index("static void scr_err674(")
        err_end = text.index("\n#endif", err_start)
        err_code = text[err_start:err_end]
    else:
        err_code = ""
    start = text.index("static err_t scr_recv670(")
    end = text.index("static void ntp_recv670(", start)
    # Trim any trailing forward decl (e.g. u32_t sys_now(void); in 6.73)
    block = text[start:end]
    if "u32_t sys_now(void);" in block:
        block = block[:block.index("u32_t sys_now(void);")]
    return (err_code + "\n" + block).strip()


class ArmRunner:
    def __init__(self, source: str, extra_flags=()):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build", prefix="scr674_arm_") as path, arm_profile():
            tmp = Path(path)
            src = tmp / "unit.c"
            obj = tmp / "unit.o"
            elf_path = tmp / "unit.elf"
            src.write_text(source, encoding="utf-8")
            build.compile_arm(src, obj, "-I", str(ROOT / "net633"), *extra_flags)
            subprocess.run([build.zig, "ld.lld", "-Ttext", hex(CODE_BASE), "--entry=dispatch",
                            str(obj), "-o", str(elf_path)], check=True)
            with elf_path.open("rb") as f:
                elf = ELFFile(f)
                self.entry = elf["e_entry"]
                sections = [(s["sh_addr"], s["sh_size"],
                             b"" if s["sh_type"] == "SHT_NOBITS" else s.data())
                            for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]]
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        end = max(addr + size for addr, size, _ in sections)
        self.cpu.mem_map(CODE_BASE, (end - CODE_BASE + 4095) & ~4095)
        for addr, size, data in sections:
            if data:
                self.cpu.mem_write(addr, data)
        self.cpu.mem_map(STACK_BASE, STACK_SIZE)
        self.cpu.mem_map(DATA_BASE, DATA_SIZE)

    def call(self, *args: int) -> int:
        buf = struct.pack(f"<{len(args)}I", *[a & 0xffffffff for a in args])
        self.cpu.mem_write(CMD_ADDR, buf)
        self.cpu.reg_write(UC_ARM_REG_SP, STACK_BASE + STACK_SIZE)
        self.cpu.reg_write(UC_ARM_REG_LR, STACK_BASE)
        self.cpu.reg_write(UC_ARM_REG_R0, CMD_ADDR)
        self.cpu.emu_start(self.entry, STACK_BASE)
        return self.cpu.reg_read(UC_ARM_REG_R0)

    def write_payload(self, data: bytes) -> int:
        self.cpu.mem_write(PAYLOAD_ADDR, data)
        return PAYLOAD_ADDR

    def write_chunks(self, chunks) -> int:
        raw = struct.pack(f"<{len(chunks)}I", *[c & 0xffffffff for c in chunks])
        self.cpu.mem_write(CHUNKS_ADDR, raw)
        return CHUNKS_ADDR


def make_msg(op: int, body_len: int, actual_body_len=None) -> bytes:
    hdr = bytearray(128)
    struct.pack_into("<I", hdr, 0, body_len)
    hdr[4] = op & 0xff
    n = body_len if actual_body_len is None else actual_body_len
    return bytes(hdr) + (b"\x5a" * n)


def build_synth_report(s674: dict, *, header=None, cleanup=(1, 0, 1), wipe=(1, 1, 1), end="[END]") -> str:
    hdr = header or report674.HEADER
    r0 = " ".join(f"lwS674{k}={s674[k]}" for k in FIELDS[0:8])
    r1 = " ".join(f"lwS674{k}={s674[k]}" for k in FIELDS[8:16])
    r2 = " ".join(f"lwS674{k}={s674[k]}" for k in FIELDS[16:22])
    r3 = " ".join(f"lwS674{k}={s674[k]}" for k in FIELDS[22:29])
    lines = [
        hdr,
        "lwMac=1 lwSyn7000=1 lwStage=5 lwAccepted=1 lwBytes=5244 lwClosed=0 lwErrors=0 lwRxBlocks=88 lwStartRetry=0 lwErr=0 lwMs=60000",
        "lwTFlags=7 lwTReady=1 lwTBootMs=880 lwTReadyMs=889 lwTStartAtMs=1891 lwTStartDoneMs=1895 lwTPumpMs=60000 lwTInMs=59000",
        "lwTSaMs=1900 lwTAcceptedMs=1910 lwTDataMs=1920 lwTClosedMs=0 lwTPreFirstMs=0 lwTPreIdMs=0 lwTMaxGap=10 lwTPumpCalls=12000 lwTInSubmits=89",
        "lwTPoll=2 lwTPollMsg=0 lwTPollTimeout=2 lwTPollError=0 lwTPollStored=0 lwTPollMore=0",
        "trace666Polls=2 trace666Sends=1 trace666Lost=0",
        "P66 1000 2 0",
        "S66 1891 5 0",
        "P66 2000 2 0",
        "trace668Starts=1 trace668Lost=0 trace668LastCtrlAt=0 trace668Nd=0 trace668NdLost=0",
        "A68 " + " ".join(f"{k}={v}" for k, v in zip(link668.A_FIELDS, [1891, 5, 0] + [0] * (len(link668.A_FIELDS) - 3))),
        "lwS645Armed=1 lwS645Svc=0 lwS645InMs=0 lwS645MaxNoIn=0 lwS645OutTo=0 lwS645OutStop=0 lwS645InTo=0 lwS645InStop=1 lwS645OutMaxMs=2 lwS645PollMs=1 lwS645MaxPoll=1",
        "lwN670MfiCertLen=607 lwN670SapBodyLen=722 lwN670EncRespErr=0 lwN670Setup1Seen=1 lwN670Setup2Seen=1 lwN670RecordSeen=1 lwN670CommandSeen=3 lwN670FeedbackSeen=3",
        f"lwN670TeardownSeen=0 lwN670OtherRtspSeen=0 lwN670EvAccepted=1 lwN670EvRxBytes=0 lwN670NtpRx=1 lwN670NtpTx=1 lwN670ScrAccepted={s674['Accepts']} lwN670ScrRxBytes={s674['RxBytes']}",
        r0,
        r1,
        r2,
        r3,
        f"wipe46={wipe[0]} dllWiped={wipe[1]} preWiped={wipe[2]} muxConns=1 muxTx=100 muxRx=100 muxReads=10 partialAcks=0",
        f"RuleAbsent={cleanup[0]} cleanupCode={cleanup[1]}",
        f"dllRemoved={cleanup[2]}",
    ]
    if end is not None:
        lines.append(end)
    return "\r\n".join(lines) + "\r\n"


class Screen674Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vm = ArmRunner(HARNESS_C)
        old_cb = extract_port_callbacks(ROOT / "backup/local-674-20261221/net633/port.c", include_err=False)
        new_cb = extract_port_callbacks(ROOT / "net633/port.c", include_err=True)
        cls.port_old = ArmRunner(
            PORT_HARNESS_TEMPLATE.replace("@PORT_CALLBACKS@", old_cb),
            extra_flags=("-DNET673", "-Wno-unused-function"),
        )
        cls.port_new = ArmRunner(
            PORT_HARNESS_TEMPLATE.replace("@PORT_CALLBACKS@", new_cb),
            extra_flags=("-DNET673", "-DNET674", "-Wno-unused-function"),
        )

    def h_reset(self):
        return self.vm.call(0)

    def h_accept(self, cid: int, now: int):
        self.vm.call(1, cid, now)

    def h_seg(self, cid: int, data: bytes, now: int):
        ptr = self.vm.write_payload(data)
        self.vm.call(2, cid, ptr, len(data), now)

    def h_eof(self, cid: int, now: int):
        self.vm.call(3, cid, now)

    def h_err(self, cid: int, now: int):
        self.vm.call(4, cid, now)

    def h_tick(self, now: int):
        self.vm.call(5, now)

    def h_stop(self, now: int):
        self.vm.call(6, now)

    def snap(self) -> dict:
        d = {k: int(self.vm.call(7, i)) for i, k in enumerate(FIELDS)}
        self.assertEqual(d["RxBytes"], d["CompleteWireBytes"] + d["PartialBytes"] + d["UnclassifiedBytes"])
        return d

    def run_stream(self, payload: bytes, chunks, *, accept_ms=1000, rx_ms=2000, stop_ms=15000, eof=False) -> dict:
        cnt = self.h_reset()
        self.assertEqual(cnt, len(FIELDS))
        self.h_accept(1, accept_ms)
        p_ptr = self.vm.write_payload(payload)
        c_ptr = self.vm.write_chunks(chunks)
        self.vm.call(8, 1, p_ptr, len(payload), c_ptr, len(chunks), rx_ms)
        if eof:
            self.h_eof(1, stop_ms - 100)
        self.h_stop(stop_ms)
        return self.snap()

    def test_four_16800_acceptance_cases_and_segmentation(self):
        case_a = make_msg(2, 0) * 131 + make_msg(2, 0)[:32]
        case_b = make_msg(2, 0) * 130 + make_msg(1, 32)
        case_c = make_msg(2, 0) * 20 + make_msg(1, 32) + make_msg(0, 13952)
        case_d = make_msg(2, 0) * 20 + make_msg(1, 32) + make_msg(0, 20000, actual_body_len=13952)

        for name, data in (("A", case_a), ("B", case_b), ("C", case_c), ("D", case_d)):
            self.assertEqual(len(data), 16800, name)

        expected = {
            "A": (16768, 32, 0, 131, 0, 0, "INCOMPLETE_MESSAGE", 2),
            "B": (16800, 0, 0, 130, 1, 0, "CONFIG_NO_VIDEO_CANDIDATE", 1),
            "C": (16800, 0, 0, 20, 1, 1, "COMPLETE_VIDEO_CANDIDATE", 1),
            "D": (2720, 14080, 0, 20, 1, 0, "INCOMPLETE_MESSAGE", 3),
        }

        chunk_modes = {
            "single": [16800],
            "byte_by_byte": [1] * 16800,
            "hdr_body_boundary": [3, 1, 1, 122, 1, 1, 31, 1, 127, 1, 128, 129, 7, 1000, 13951, 1],
            "multi_pbuf_chain": [64, 64, 5, 123, 32, 256, 512, 1024, 2048, 4096],
            "coalesced": [4096, 4096, 8608],
        }

        for name, data in (("A", case_a), ("B", case_b), ("C", case_c), ("D", case_d)):
            exp_wire, exp_part, exp_uncl, exp_ka, exp_cfg, exp_vid, exp_cls, exp_stop = expected[name]
            ref = None
            for mode, chunks in chunk_modes.items():
                got = self.run_stream(data, chunks)
                if ref is None:
                    ref = got
                else:
                    self.assertEqual(got, ref, f"case {name} mode {mode} diverged")
                self.assertEqual(got["RxBytes"], 16800)
                self.assertEqual(got["CompleteWireBytes"], exp_wire)
                self.assertEqual(got["PartialBytes"], exp_part)
                self.assertEqual(got["UnclassifiedBytes"], exp_uncl)
                self.assertEqual(got["KeepaliveMsgs"], exp_ka)
                self.assertEqual(got["ConfigMsgs"], exp_cfg)
                self.assertEqual(got["VideoCandMsgs"], exp_vid)
                self.assertEqual(got["StopReason"], exp_stop)

            report = build_synth_report(ref)
            self.assertEqual(pair_check.assess(report), "SD674_SCREEN_METADATA")
            details = pair_check._assess(report, details673=True)
            self.assertIn(f"screen={exp_cls} ", details)
            self.assertIn("decoded=NOT_MEASURED presented=NOT_MEASURED", details)

    def test_r1_counterexamples_and_timing_boundaries(self):
        # 1. Early EOF (1000 ms duration) must freeze stopRelMs=1000 and never reach 10s on later tick/stop
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(2, 0), 1400)
        self.h_eof(1, 2000)
        self.h_tick(11000)
        self.h_stop(60000)
        d = self.snap()
        self.assertEqual(d["StopRelMs"], 1000)
        self.assertEqual(d["StateAt10s"], 0)
        self.assertEqual(d["TimeFlags"] & 64, 0)
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("stopReason=PEER_EOF_CLEAN window10s=SHORT_WINDOW at10s=NOT_REACHED", det)
        self.assertIn("stopRelMs=1000", det)

        # 2. Early TCP_ERR (1000 ms duration) must freeze stopRelMs=1000 and never reach 10s
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(2, 0), 1400)
        self.h_err(1, 2000)
        self.h_tick(11000)
        self.h_stop(60000)
        d = self.snap()
        self.assertEqual(d["StopRelMs"], 1000)
        self.assertEqual(d["StateAt10s"], 0)
        self.assertEqual(d["TimeFlags"] & 64, 0)
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("stopReason=TCP_ERR window10s=SHORT_WINDOW at10s=NOT_REACHED", det)
        self.assertIn("stopRelMs=1000", det)

        # 3. Reconnect (1s + 5s, cand 100ms into conn 2) must be MULTI_CONNECTION with NA single-conn timings
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(2, 0), 1400)
        self.h_eof(1, 2000)
        self.h_tick(11000)
        self.h_accept(2, 55000)
        self.h_seg(2, make_msg(0, 64), 55100)
        self.h_stop(60000)
        d = self.snap()
        self.assertEqual(d["TimeFlags"] & (2 | 4 | 8 | 16 | 32 | 64), 0)
        self.assertEqual(d["StateAt10s"], 0)
        self.assertEqual(d["VideoCandMsgs"], 1)
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("screen=COMPLETE_VIDEO_CANDIDATE ", det)
        self.assertIn("window10s=MULTI_CONNECTION at10s=NA lateCandidate=NA", det)
        self.assertIn("firstCandRelMs=NA stopRelMs=NA", det)

        # 4. Single-connection true late candidate (1000..60000, first cand at 11100) -> lateCandidate=1
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(2, 0), 1400)
        self.h_seg(1, make_msg(0, 64), 11100)
        self.h_stop(60000)
        d = self.snap()
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("window10s=REACHED at10s=KEEPALIVE_ONLY lateCandidate=1", det)
        self.assertIn("firstCandRelMs=10100 stopRelMs=59000", det)

        # 5. Three contradictory PC reports must all be rejected as SD674_INCONSISTENT
        base = self.run_stream(make_msg(2, 0), [128])
        fake_128 = dict(base, KeepaliveMsgs=0, VideoCandMsgs=1, TimeFlags=base["TimeFlags"] | 16,
                        FirstCandRelMs=base["FirstRxRelMs"], StateAt10s=4)
        self.assertEqual(pair_check.assess(build_synth_report(fake_128)), "SD674_INCONSISTENT")
        fake_st10 = dict(base, StateAt10s=4)
        self.assertEqual(pair_check.assess(build_synth_report(fake_st10)), "SD674_INCONSISTENT")
        bad_stop = dict(base, StopRelMs=1, TimeFlags=base["TimeFlags"] & ~64, StateAt10s=0)
        self.assertEqual(pair_check.assess(build_synth_report(bad_stop)), "SD674_INCONSISTENT")

        # 6. 9999 / 10000 / 10001 ms boundaries for [0, 10000) snapshot
        for rel, exp_at10, exp_late in ((9999, "VIDEO_CANDIDATE", 0), (10000, "NO_BYTES", 1), (10001, "NO_BYTES", 1)):
            self.h_reset()
            self.h_accept(1, 1000)
            self.h_seg(1, make_msg(0, 64), 1000 + rel)
            self.h_stop(20000)
            d = self.snap()
            det = pair_check._assess(build_synth_report(d), details673=True)
            self.assertIn(f"window10s=REACHED at10s={exp_at10} lateCandidate={exp_late}", det, f"rel={rel}")
            self.assertIn(f"firstCandRelMs={rel} ", det, f"rel={rel}")

        # 7. Disconnect right at 9999 ms vs 10000 ms
        for rel, exp_win, exp_at10 in ((9999, "SHORT_WINDOW", "NOT_REACHED"), (10000, "REACHED", "KEEPALIVE_ONLY")):
            self.h_reset()
            self.h_accept(1, 1000)
            self.h_seg(1, make_msg(2, 0), 1500)
            self.h_eof(1, 1000 + rel)
            self.h_stop(30000)
            d = self.snap()
            det = pair_check._assess(build_synth_report(d), details673=True)
            self.assertIn(f"window10s={exp_win} at10s={exp_at10}", det)
            self.assertIn(f"stopRelMs={rel}", det)

        # 8. Partial-hdr EOF, partial-body EOF, and oversize preserved across EOF/stop
        self.h_reset(); self.h_accept(1, 1000); self.h_seg(1, make_msg(2, 0)[:32], 1200); self.h_eof(1, 2000); self.h_stop(15000)
        det = pair_check._assess(build_synth_report(self.snap()), details673=True)
        self.assertIn("stopReason=PEER_EOF_PARTIAL_HDR window10s=SHORT_WINDOW", det)

        self.h_reset(); self.h_accept(1, 1000); self.h_seg(1, make_msg(0, 500, actual_body_len=100), 1200); self.h_eof(1, 2000); self.h_stop(15000)
        det = pair_check._assess(build_synth_report(self.snap()), details673=True)
        self.assertIn("stopReason=PEER_EOF_PARTIAL_BODY window10s=SHORT_WINDOW", det)

        bad_hdr = bytearray(128); struct.pack_into("<I", bad_hdr, 0, 8 * 1024 * 1024 + 1)
        self.h_reset(); self.h_accept(1, 1000); self.h_seg(1, bytes(bad_hdr), 1200); self.h_eof(1, 2000); self.h_stop(15000)
        det = pair_check._assess(build_synth_report(self.snap()), details673=True)
        self.assertIn("stopReason=OVERSIZE_BODY window10s=SHORT_WINDOW", det)
        self.assertIn("stopRelMs=1000", det)

        # 9. Candidate followed by trailing partial keeps BOTH COMPLETE_VIDEO_CANDIDATE and partial stopReason
        self.h_reset(); self.h_accept(1, 1000)
        self.h_seg(1, make_msg(0, 256) + make_msg(0, 500, actual_body_len=40), 2000)
        self.h_stop(15000)
        det = pair_check._assess(build_synth_report(self.snap()), details673=True)
        self.assertIn("screen=COMPLETE_VIDEO_CANDIDATE ", det)
        self.assertIn("stopReason=WINDOW_STOP_PARTIAL_BODY window10s=REACHED at10s=VIDEO_CANDIDATE", det)

        # 10. Event at 0 ms distinguished from NO_ACCEPT
        self.h_reset(); self.h_accept(1, 0); self.h_seg(1, make_msg(2, 0), 0); self.h_stop(0)
        det = pair_check._assess(build_synth_report(self.snap()), details673=True)
        self.assertIn("screen=KEEPALIVE_ONLY ", det)
        self.assertIn("acceptMs=0 firstRxRelMs=0 lastRxRelMs=0 firstCfgRelMs=NA firstCandRelMs=NA stopRelMs=0", det)

    def test_edge_cases(self):
        cls_of = lambda row: report674.classify_screen({f"lwS674{k}": v for k, v in row.items()})

        # 1. Zero connection
        self.h_reset(); self.h_stop(15000)
        d = self.snap()
        self.assertEqual(cls_of(d), "NO_ACCEPT")
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("acceptMs=NA firstRxRelMs=NA lastRxRelMs=NA firstCfgRelMs=NA firstCandRelMs=NA stopRelMs=NA", det)

        # 2. Empty connection
        self.h_reset(); self.h_accept(1, 1000); self.h_stop(15000)
        d = self.snap()
        self.assertEqual(cls_of(d), "ACCEPTED_NO_BYTES")
        self.assertEqual(d["StateAt10s"], 1)

        # 3. Pure keepalive
        d = self.run_stream(make_msg(2, 0) * 10, [1280])
        self.assertEqual(cls_of(d), "KEEPALIVE_ONLY")
        self.assertEqual(d["StateAt10s"], 2)

        # 4. Empty video candidate (op=0, len=0)
        d = self.run_stream(make_msg(0, 0), [128])
        self.assertEqual(d["VideoCandMsgs"], 0)
        self.assertEqual(d["EmptyVideoMsgs"], 1)
        self.assertEqual(cls_of(d), "INSUFFICIENT_EVIDENCE")

        # 5. Non-empty keepalive (op=2, len=16)
        d = self.run_stream(make_msg(2, 16), [144])
        self.assertEqual(d["KeepaliveMsgs"], 0)
        self.assertEqual(d["NonEmptyKeepaliveMsgs"], 1)
        self.assertEqual(cls_of(d), "INSUFFICIENT_EVIDENCE")

        # 6. Unknown opcode (op=7, len=32)
        d = self.run_stream(make_msg(7, 32), [160])
        self.assertEqual(d["UnknownOpMsgs"], 1)
        self.assertEqual(d["VideoCandMsgs"], 0)
        self.assertEqual(cls_of(d), "INSUFFICIENT_EVIDENCE")

        # 7. Oversized length (> 8 MiB and 0xFFFFFFFF)
        for bad_len in (8 * 1024 * 1024 + 1, 0xFFFFFFFF):
            bad_hdr = bytearray(128)
            struct.pack_into("<I", bad_hdr, 0, bad_len)
            bad_hdr[4] = 0
            d = self.run_stream(bytes(bad_hdr) + b"\x11" * 200, [50, 100, 178])
            self.assertEqual(d["OversizeCount"], 1)
            self.assertEqual(d["CompleteWireBytes"], 0)
            self.assertEqual(d["PartialBytes"], 0)
            self.assertEqual(d["UnclassifiedBytes"], 328)
            self.assertEqual(d["StopReason"], 7)
            self.assertEqual(cls_of(d), "UNKNOWN")
            self.assertEqual(pair_check.assess(build_synth_report(d)), "SD674_SCREEN_METADATA")

        # 8. Reconnect after mid-header EOF: legacy partial bytes preserved and accepted by PC parser
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(2, 0)[:32], 1500)
        self.h_eof(1, 2000)
        self.h_accept(2, 2500)
        self.h_seg(2, make_msg(2, 0), 3000)
        self.h_stop(15000)
        d = self.snap()
        self.assertEqual(d["Accepts"], 2)
        self.assertEqual(d["Reconnects"], 1)
        self.assertEqual(d["PeerEofCount"], 1)
        self.assertEqual(d["RxBytes"], 160)
        self.assertEqual(d["CompleteWireBytes"], 128)
        self.assertEqual(d["PartialBytes"], 32)
        self.assertEqual(d["PartialKind"], 0)
        self.assertEqual(d["KeepaliveMsgs"], 1)
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertTrue(det.startswith("SD674_SCREEN_METADATA\n"))
        self.assertIn("window10s=MULTI_CONNECTION at10s=NA lateCandidate=NA", det)

        # 9. Concurrent connection -> unclassified bytes + MULTI_CONNECTION
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_accept(2, 1100)
        self.h_seg(2, make_msg(0, 64), 1200)
        self.h_seg(1, make_msg(2, 0), 1300)
        self.h_stop(15000)
        d = self.snap()
        self.assertEqual(d["ConcurrentAccepts"], 1)
        self.assertEqual(d["KeepaliveMsgs"], 1)
        self.assertEqual(d["VideoCandMsgs"], 0)
        self.assertEqual(d["CompleteWireBytes"], 128)
        self.assertEqual(d["UnclassifiedBytes"], 192)
        self.assertEqual(cls_of(d), "UNKNOWN")
        det = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("window10s=MULTI_CONNECTION at10s=NA lateCandidate=NA", det)

        # 10. Short window (< 10s)
        d = self.run_stream(make_msg(2, 0) * 5, [640], accept_ms=55000, rx_ms=56000, stop_ms=60000)
        self.assertEqual(d["TimeFlags"] & 64, 0)
        self.assertEqual(d["StateAt10s"], 0)
        details = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("window10s=SHORT_WINDOW at10s=NOT_REACHED", details)

        # 11. Early candidate followed by 50s stillness never reverts
        self.h_reset()
        self.h_accept(1, 1000)
        self.h_seg(1, make_msg(0, 512), 1300)
        self.h_tick(11000)
        self.h_seg(1, make_msg(2, 0) * 5, 50000)
        self.h_stop(60000)
        d = self.snap()
        self.assertEqual(d["StateAt10s"], 4)
        self.assertEqual(d["FirstCandRelMs"], 300)
        details = pair_check._assess(build_synth_report(d), details673=True)
        self.assertIn("screen=COMPLETE_VIDEO_CANDIDATE ", details)
        self.assertIn("at10s=VIDEO_CANDIDATE lateCandidate=0", details)

    def test_real_port_callbacks_old_vs_new_20_cases(self):
        """Exercise verbatim 6.73 vs 6.74 R1 scr_accept670/scr_recv670/scr_err674 on ARMv4T."""
        streams = {
            "A": make_msg(2, 0) * 131 + make_msg(2, 0)[:32],
            "B": make_msg(2, 0) * 130 + make_msg(1, 32),
            "C": make_msg(2, 0) * 20 + make_msg(1, 32) + make_msg(0, 13952),
            "D": make_msg(2, 0) * 20 + make_msg(1, 32) + make_msg(0, 20000, actual_body_len=13952),
            "KA": make_msg(2, 0) * 10,
        }
        splits = [
            (1, 4, 123),
            (64, 64, 32),
            (127, 1, 256),
            (512, 1024, 2048),
        ]
        total_cases = 0
        for name, data in streams.items():
            for l0, l1, l2 in splits:
                total_cases += 1
                for vm in (self.port_old, self.port_new):
                    vm.call(0)
                    vm.call(1, 0, 1000)
                    pos = 0
                    while pos < len(data):
                        rem = len(data) - pos
                        a = min(l0, rem)
                        b = min(l1, rem - a)
                        c = min(l2, rem - a - b)
                        chunk = data[pos:pos + a + b + c]
                        ptr = vm.write_payload(chunk)
                        vm.call(2, 0, ptr, a, b, c, 2000)
                        pos += len(chunk)
                    vm.call(3, 0, 3000)
                self.assertEqual(self.port_old.call(7), self.port_new.call(7), f"{name} acc")
                self.assertEqual(self.port_old.call(8), self.port_new.call(8), f"{name} rx")
                n_old = self.port_old.call(9)
                n_new = self.port_new.call(9)
                self.assertEqual(n_old, n_new, f"{name} log_n")
                for i in range(n_old):
                    self.assertEqual(self.port_old.call(10, i), self.port_new.call(10, i), f"{name} op@{i}")
                    self.assertEqual(self.port_old.call(11, i), self.port_new.call(11, i), f"{name} arg@{i}")
        self.assertEqual(total_cases, 20)

        # Verify early EOF & early ERR freeze timing directly through real port.c callbacks
        for is_err, exp_stop_reason in ((False, 4), (True, 8)):
            self.port_new.call(0)
            self.port_new.call(1, 0, 1000)
            ka = make_msg(2, 0)
            ptr = self.port_new.write_payload(ka)
            self.port_new.call(2, 0, ptr, 64, 32, 32, 1400)
            self.port_new.call(4 if is_err else 3, 0, 2000)
            self.port_new.call(5, 11000)
            self.port_new.call(6, 60000)
            d = {k: int(self.port_new.call(12, i)) for i, k in enumerate(FIELDS)}
            self.assertEqual(d["StopReason"], exp_stop_reason)
            self.assertEqual(d["StopRelMs"], 1000)
            self.assertEqual(d["StateAt10s"], 0)
            self.assertEqual(d["TimeFlags"] & 64, 0)

    def test_parser_negative_guards(self):
        d = self.run_stream(make_msg(2, 0) * 10, [1280])
        rep = build_synth_report(d)
        self.assertEqual(pair_check.assess(rep), "SD674_SCREEN_METADATA")
        self.assertEqual(pair_check.assess(build_synth_report(d, end=None)), "INCOMPLETE")
        self.assertEqual(pair_check.assess(build_synth_report(d, cleanup=(1, 1, 1))), "CLEANUP")
        self.assertEqual(pair_check.assess(build_synth_report(d, wipe=(0, 1, 1))), "WIPE")
        # Byte conservation mismatch
        self.assertEqual(pair_check.assess(rep.replace("lwS674CompleteWireBytes=1280", "lwS674CompleteWireBytes=1200")),
                         "SD674_INCONSISTENT")
        # Missing row
        missing = "\r\n".join(line for line in rep.splitlines() if not line.startswith("lwS674TimeFlags=")) + "\r\n"
        self.assertEqual(pair_check.assess(missing), "SD674_INCONSISTENT")
        # Mixed 6.73 header with lwS674 row
        mixed = rep.replace(report674.HEADER, "CEProbe 6.73 / 05AC:12A8 / cfg6 NCM 3/4 full-duplex + no-abort + p7b-keep + 60s / SD")
        self.assertEqual(pair_check.assess(mixed), "MIXED_REPORT")
        # Zero accept with message count
        zero = {k: 0 for k in FIELDS}
        self.assertEqual(pair_check.assess(build_synth_report(zero)), "SD674_SCREEN_METADATA")
        self.assertEqual(pair_check.assess(build_synth_report(dict(zero, KeepaliveMsgs=1))), "SD674_INCONSISTENT")
        # StopReason=PEER_EOF_CLEAN with PeerEofCount=0
        self.assertEqual(pair_check.assess(build_synth_report(dict(d, StopReason=4, PeerEofCount=0))), "SD674_INCONSISTENT")
        # StopReason=TCP_ERR with ErrCount=0
        self.assertEqual(pair_check.assess(build_synth_report(dict(d, StopReason=8, ErrCount=0))), "SD674_INCONSISTENT")
        # Multi-connection with non-zero StateAt10s or 10s flag
        bad_multi = dict(d, Accepts=2, Reconnects=1)
        self.assertEqual(pair_check.assess(build_synth_report(bad_multi)), "SD674_INCONSISTENT")

    def test_full_report_capacity_real_formatter(self):
        """Measure lwS674* via real probe/swap.c UTF-16 formatter + per-section conservative bound."""
        swap = (ROOT / "probe/swap.c").read_text(encoding="utf-8")
        start = swap.index("#ifdef NEXT666", swap.index("#define VIDEO\n"))
        end = swap.index('#include "ui.h"', start)
        fmt = swap[start:end]
        self.assertIn("#define LIMIT 40960", fmt)
        fmt_vm = ArmRunner(FMT_HARNESS_TEMPLATE.replace("@FORMATTER@", fmt), extra_flags=("-DNEXT666",))
        max_s674_units = fmt_vm.call(0)
        self.assertEqual(max_s674_units, 887)

        # Anchor non-trace body on real QH64.TXT (17,020 UTF-16 units) + header delta (+5)
        qh64_text = (ROOT / "release/SD673/CEProbe/QH64.TXT").read_bytes().decode("utf-16")
        qh64_lines = qh64_text.splitlines(keepends=True)
        non_trace = [l for l in qh64_lines if not l.startswith(("trace666", "P66 ", "S66 ", "trace668", "A68 ", "N68 "))]
        qh64_non_trace_units = sum(len(l) for l in non_trace)
        self.assertEqual(qh64_non_trace_units, 17020)

        header_delta = len(report674.HEADER) - len(qh64_lines[0].rstrip("\r\n"))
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
        total_bound = qh64_non_trace_units + header_delta + max_t666 + max_t668 + max_s674_units
        self.assertEqual(total_bound, 34239)
        self.assertLess(total_bound, 40959)


if __name__ == "__main__":
    unittest.main()
