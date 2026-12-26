"""Comprehensive offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.86 SD.

Covers all 6.86 fixes:
1. /info bplist (resourceID=1 & resourceID=2, INFO686_MAC_OFFSET) and HAP event bplists
   (forceKeyFrame(uuid) and changeModes(resourceID=2, transferType=2)).
2. SETUP #2 audioBufferSize = rate * channels * 2 / 4 under NET684 (present on 100/101,
   absent on screen 110).
3. Full ARM NET684SIM.DLL integration:
   - /info resourceID=2 flag, SETUP #2 audioBufferSize flag
   - RECORD + modesChanged -> HAP-encrypted changeModes(resourceID=2, transferType=2)
   - modesChanged(resourceID=2, entity=1) -> AudOwnerPhone=1
   - Video ring overflow -> need_idr=1, P-frame skip (GopDrops++), rate-limited
     forceKeyFrame(uuid) (ForceKfTx>=1), fresh IDR clears need_idr=0
   - Touch stale discard relaxed to 4000 ms (3500 ms kept, 4500 ms expired)
4. ARMv5TE edge264 + runtime edge264_skip_deblock benchmark & quality:
   - skip_deblock=0 matches PyAV reference frames bit-exact on 4-frame 800x480 High@L3.1
   - skip_deblock=1 achieves >= 1.55x speedup with mean Y diff < 0.2
   - Zero ARMv6-only or VFP instructions in edge264.o & edge264_rt_sd684.o
5. Persistent PAIR684.DAT + pair46.h ARM test:
   - First run writes/verifies atomic PAIR684.TMP -> PAIR684.DAT & wipes RAM
   - Second run loads cached record with 0 keygen ms, skips Stage 2-3 (pairAttempts=0),
     succeeds in Stage 4-5 (PairFastTry=1, PairFastOk=1, PairFallback=0)
   - StartSession InvalidHostID triggers seamless fallback (PairFallback=1) -> re-pair
   - Corrupt CRC32 rejected; pair684_forget() zero-overwrites & deletes file (PairWiped=1)
6. ui684.h + priorities + GOP flush + unplug auto-exit + report686/pair_check matrix:
   - Default nightMode=1, skipDeblock=1, permanentMode=1, audioEnabled=1
   - CeSetThreadPriority(253) for async worker, CeSetThreadPriority(250) for audio worker
   - Fast GOP flush drops queued P-frames when need_idr=1
   - Top-right triple-tap (2 s), wide top swipe (y<=72, dy>=60, dx<=120, 500 ms delay),
     top-right 1.0 s hold, Settings -> Advanced Debug -> Forget Pair
   - Automatic completion, 3 s verified-save return, manual menu save, and SD retry
   - Worst-case report <= 40,959 UTF-16, zero FORBIDDEN, report686/pair_check matrix,
     synthetic 6.82/6.80 parser regression, and SD686_QA_STAGE verification.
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

import build
import build_sd686
from build_sd665 import arm_profile
from test_sd680 import (
    Model680,
    RING_ADDR,
    TcpConn,
    _make_high_l31_sample,
    _split_annexb_nals,
    _annexb_to_avcc,
    make_tcp_eth,
    ncm_block,
)
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd683 import extract_rtsp_reply, hap_open_frames, hap_seal_frames

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report686  # noqa: E402


def _extract_c_array(path, var_name):
    txt = Path(path).read_text(encoding="utf-8")
    idx = txt.index(f"{var_name}[")
    brace_l = txt.index("{", idx)
    brace_r = txt.index("}", brace_l)
    return bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", txt[brace_l:brace_r]))


# ---------------------------------------------------------------------------
# Build ARMv4T NET684SIM.DLL (real port.c + pair649.c + lwIP + BearSSL)
# ---------------------------------------------------------------------------
@arm_profile()
def _build_net684_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net684sim_"))
    objects, lwflags = build_sd686.network_objects(stage)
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
            "-DNET678", "-DNET679", "-DNET680", "-DNET681", "-DNET682", "-DNET683",
            "-DNET684",
            "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"),
        )
        objects.append(obj)
    port_o = out / "port.o"
    build.compile_arm("net633/port.c", port_o, *lwflags, "-Dentry=unused633")
    objects.append(port_o)

    shim_c = stage / "sim684.c"
    shim_c.write_text(
        '#include "net633/first652_fields.h"\n'
        '#include "net633/postm4_670_fields.h"\n'
        '#include "net633/net680_fields.h"\n'
        '#include "net633/net682_fields.h"\n'
        '#include "net633/net683_fields.h"\n'
        '#include "net633/net684_fields.h"\n'
        '#include "net633/vid680_ring.h"\n'
        '#include "net633/aud683_ring.h"\n'
        '#include "net633/setup683_bplist.h"\n'
        '#include "net633/cmd678.h"\n'
        '#include <stdint.h>\n'
        '#include <string.h>\n'
        'void *memcpy(void *, const void *, unsigned);\n'
        'void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n'
        'extern void aud683_set_ring(void *);\n'
        'extern void vid680_set_ring(void *);\n'
        'extern void cmd678_on_ev_key(const uint8_t key[32]);\n'
        'extern void cmd678_on_ctrl_command(const uint8_t *body, size_t len);\n'
        'extern void pair670_inc(unsigned idx);\n'
        'extern void port684_on_info_audio_res(void);\n'
        'extern void port684_on_audio_buf(uint32_t sz);\n'
        'unsigned sim684_base(unsigned w) {\n'
        '  switch (w) {\n'
        '    case 0: return NET684_BASE;\n'
        '    case 1: return sizeof(VidRing680);\n'
        '    case 2: return (unsigned)offsetof(VidRing680, cfg683);\n'
        '    case 3: return (unsigned)offsetof(VidRing680, cfg684);\n'
        '    case 4: return NET683_BASE;\n'
        '    case 5: return NET680_BASE;\n'
        '    case 6: return (unsigned)offsetof(VidRing680, input681);\n'
        '    case 7: return POSTM4_670_BASE;\n'
        '    case 8: return CMD678_BASE;\n'
        '    default: return 0xffffffffu;\n'
        '  }\n'
        '}\n'
        'unsigned get_base680(unsigned w) {\n'
        '  if (w == 4) return NET680_BASE;\n'
        '  if (w == 5) return sizeof(VidRing680);\n'
        '  return sim684_base(w);\n'
        '}\n'
        'unsigned ut684_setup_reply(const uint8_t *req, unsigned rlen, uint8_t *out, unsigned cap) {\n'
        '  Setup683Req sr; Setup683RespItem items[SETUP683_MAX_STREAMS]; unsigned n=0;\n'
        '  if (!setup683_parse_streams(req, rlen, &sr)) return 0;\n'
        '  for (unsigned i=0; i<sr.count; i++) {\n'
        '    const Setup683ReqItem *it = &sr.items[i];\n'
        '    if (it->type == 110u) {\n'
        '      items[n].type=110; items[n].data_port=7003; items[n].ctrl_port=0; items[n].conn_id=0; items[n].audio_buf_size=0; n++;\n'
        '    } else if (it->type == 100u || it->type == 101u) {\n'
        '      uint32_t rate=0, ch=0;\n'
        '      if (aud683_parse_lpcm_format(it->audio_format, &rate, &ch)) {\n'
        '        items[n].type=it->type; items[n].data_port=(it->type==100)?7004:7006;\n'
        '        items[n].ctrl_port=(it->type==100)?7005:7007; items[n].conn_id=it->conn_id;\n'
        '        items[n].audio_buf_size=(rate * ch * 2u) / 4u; n++;\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '  return (unsigned)setup683_encode_reply(items, n, out, cap);\n'
        '}\n'
        'unsigned ut684_push_avcc(VidRing680 *r, const uint8_t *p, unsigned n, unsigned nls, unsigned is_idr) {\n'
        '  return vid680_push_avcc(r, p, n, nls, is_idr);\n'
        '}\n'
        'unsigned ut684_seal_fkf(const uint8_t *ev_key, uint8_t *wire, unsigned cap) {\n'
        '  Cmd678 c; cmd678_reset(&c); cmd678_set_ev_key(&c, ev_key);\n'
        '  return (unsigned)cmd684_seal_force_key_frame_uuid(&c, wire, cap);\n'
        '}\n'
        'unsigned ut684_seal_cm(const uint8_t *ev_key, uint8_t *wire, unsigned cap) {\n'
        '  Cmd678 c; cmd678_reset(&c); cmd678_set_ev_key(&c, ev_key);\n'
        '  return (unsigned)cmd684_seal_change_modes_audio(&c, wire, cap);\n'
        '}\n'
        'int ut684_check_audio_owner(const uint8_t *body, unsigned len) {\n'
        '  return cmd684_check_modes_audio_owner(body, len);\n'
        '}\n'
        'void ut684_ev_key(const uint8_t *ev_key) { cmd678_on_ev_key(ev_key); }\n'
        'void ut684_record_seen(void) { pair670_inc(P670_RecordSeen); }\n'
        'void ut684_ctrl_cmd(const uint8_t *body, unsigned len) { cmd678_on_ctrl_command(body, len); }\n'
        'void ut684_info_sent(void) { port684_on_info_audio_res(); }\n'
        'void ut684_audio_buf(unsigned sz) { port684_on_audio_buf(sz); }\n'
        'void ut684_set_scr_active(void) { /* handled via real TCP accept in test */ }\n'
        'int entry(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }\n',
        encoding="ascii",
    )

    exports = (
        "boot", "pump633", "stats633",
        "pair651_set_mfi", "pair651_clear_mfi",
        "pair680_set_seed", "port680_should_recover", "port680_reset_ctrl",
        "port680_note_recover_start", "port680_busy",
        "vid680_set_ring", "aud683_set_ring",
        "get_base680", "sim684_base",
        "ut684_setup_reply", "ut684_push_avcc",
        "ut684_seal_fkf", "ut684_seal_cm", "ut684_check_audio_owner",
        "ut684_ev_key", "ut684_record_seen", "ut684_ctrl_cmd",
        "ut684_info_sent", "ut684_audio_buf",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET684SIM", *build_sd686.NETFLAGS, "-I", str(ROOT), "-I", str(ROOT / "net633"),
            "-I", str(lib / "inc"),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET684SIM.DLL"


class Model684(Model680):
    UT_HEAP_BASE = 0x03000000
    UT_HEAP_SIZE = 0x00100000

    def __init__(self, image: Path, base=0x10000000, seed=None, attach_ring=False, mfi=None):
        super().__init__(image, base=base, seed=seed, attach_ring=attach_ring, mfi=mfi)
        self.mu = self.u
        self.ring_ptr = RING_ADDR
        self.u.mem_map(self.UT_HEAP_BASE, self.UT_HEAP_SIZE)
        self._heap_off = 0
        if attach_ring:
            self.u.mem_write(RING_ADDR, struct.pack("<I", 0x56363836))

    def hook(self, u, pc, size, user):
        name = self.apis[pc]
        if name == "GetTickCount":
            from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
            u.reg_write(UC_ARM_REG_R0, self.now & 0xffffffff)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if name == "InterlockedCompareExchange":
            from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_PC, UC_ARM_REG_LR
            addr = u.reg_read(UC_ARM_REG_R0)
            exch = u.reg_read(UC_ARM_REG_R1) & 0xffffffff
            comp = u.reg_read(UC_ARM_REG_R2) & 0xffffffff
            old = struct.unpack("<I", u.mem_read(addr, 4))[0]
            if old == comp:
                u.mem_write(addr, struct.pack("<I", exch))
            u.reg_write(UC_ARM_REG_R0, old)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        return super().hook(u, pc, size, user)

    def alloc(self, data: bytes) -> int:
        size = max(8, (len(data) + 7) & ~7)
        addr = self.UT_HEAP_BASE + self._heap_off
        self._heap_off += size
        if data:
            self.u.mem_write(addr, data)
        return addr

    def n684(self):
        base = self.call("sim684_base", 0) & 0xffffffff
        return [self.stat(base + i) for i in range(9)]


# ---------------------------------------------------------------------------
# Build ARMv4T/ARMv5TE swap684.elf (real screen12+ui684+pair684_store+vid683_async+aud683_wave)
# ---------------------------------------------------------------------------
EXTRA_684_HARNESS_C = r'''
static unsigned g684_prio_log[8][2];
static unsigned g684_prio_cnt = 0u;
static unsigned g684_pair_file_exists = 0u;
static unsigned g684_pair_tmp_exists = 0u;
static unsigned g684_pair_move_cnt = 0u;
static unsigned g684_pair_del_cnt = 0u;
static unsigned char g684_pair_file[4096];
static unsigned g684_pair_file_len = 0u;
static unsigned char g684_pair_tmp[4096];
static unsigned g684_pair_tmp_len = 0u;
static unsigned g684_fd_kind = 0u, g684_fd_pos = 0u;

unsigned h684_mock_set_prio(U th, int prio) {
    if (g684_prio_cnt < 8u) {
        g684_prio_log[g684_prio_cnt][0] = th;
        g684_prio_log[g684_prio_cnt][1] = (unsigned)prio;
        g684_prio_cnt++;
    }
    return 1u;
}
unsigned h684_mock_move_file(const C *src, const C *dst) {
    (void)src; (void)dst;
    if (!g684_pair_tmp_exists) return 0u;
    memcpy(g684_pair_file, g684_pair_tmp, g684_pair_tmp_len);
    g684_pair_file_len = g684_pair_tmp_len;
    g684_pair_file_exists = 1u;
    g684_pair_tmp_exists = 0u;
    g684_pair_move_cnt++;
    return 1u;
}
static unsigned g684_fail_report, g684_fail_pair_tmp, g684_fail_pair_delete;
unsigned h684_mock_del_file(const C *path) {
    if (g684_fail_pair_delete) return 0u;
    g684_pair_del_cnt++;
    if (wstr_ends(path, L"PAIR684.DAT")) { g684_pair_file_exists = 0u; g684_pair_file_len = 0u; }
    if (wstr_ends(path, L"PAIR684.TMP")) { g684_pair_tmp_exists = 0u; g684_pair_tmp_len = 0u; }
    return 1u;
}

unsigned h684_get_defaults(void) {
    return (settings683.permanentMode << 0) |
           (settings683.audioEnabled << 1) |
           (settings683.nightMode << 2) |
           (settings683.asyncDecode << 3) |
           (settings683.skipDeblock << 4);
}
unsigned h684_ui_init_carplay(unsigned tick) {
    g_tick = tick;
    started = 1000u;
    phase = WAIT_PHONE;
    playing = 1u;
    stopping23 = 0u;
    memset(&vid680, 0, sizeof(vid680));
    vid680.ring = &g_ring_storage;
    memset(vid680.ring, 0, sizeof(VidRing680));
    vid680.ring->magic = VID680_MAGIC;
    vid680.ring->input681.magic = T681_MAGIC;
    vid680.ring->input681.origin = 1000u;
    vid680.ring->input681.epoch = 1u;
    vid680.ring->input681.ready = 1u;
    vid680.flags = V680_F_RING_OK | V680_F_RENDERED | V680_F_SW_MODE | V680_F_FB_MODE | V680_F_HW_INIT_OK;
    vid680.hdrOk = 1u;
    vid680.vrOk = 1u;
    g_ring_ptr = vid680.ring;
    ui681_start(g_mock_win_h);
    ui683_sync_cfg(0);
    ui681.active = 1u;
    ui681.page = PAGE683_CARPLAY;
    ui681.focused = 1u;
    ui681.menuOpen = 0u;
    vid681Scene = 1u;
    vid681Config = 1u;
    return 1u;
}
unsigned h684_ui_msg(unsigned msg, unsigned xy, unsigned tick, unsigned w) {
    g_tick = tick;
    ui681.msgTick = tick;
    ui681.msgValid = 1u;
    return (unsigned)ui681_input(g_mock_win_h, msg, w, xy);
}
unsigned h684_ui_poll(unsigned tick) {
    g_tick = tick;
    ui681_poll(g_mock_win_h);
    return ui681.menuOpen | (ui681.tripleTapMenus << 8) | (ui681.swipeMenus << 16);
}
unsigned h684_ui_close_menu(void) {
    ui683_close_menu(g_mock_win_h);
    return ui681.menuOpen;
}
unsigned h684_ui_test_settings_adv(void) {
    core = GetModuleHandleW(L"coredll.dll");
    memset(&ui681, 0, sizeof(ui681));
    phase = REMOVE;
    playing = 0u;
    settings683.nightMode = 1u;
    settings683.skipDeblock = 1u;
    settings683.audioEnabled = 1u;
    /* Home -> Settings */
    ui681_input(g_mock_win_h, 0x201u, 1u, (120u << 16) | 600u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (120u << 16) | 600u);
    if (ui681.page != PAGE683_SETTINGS) return 10u;
    /* Settings -> Advanced Debug */
    ui681_input(g_mock_win_h, 0x201u, 1u, (380u << 16) | 400u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (380u << 16) | 400u);
    if (ui681.page != PAGE684_ADVANCED) return 11u;
    /* Toggle fast decode off */
    ui681_input(g_mock_win_h, 0x201u, 1u, (150u << 16) | 580u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (150u << 16) | 580u);
    if (settings683.skipDeblock != 0u) return 12u;
    /* Return to Settings, then toggle Forget Pair */
    ui681_input(g_mock_win_h, 0x201u, 1u, (40u << 16) | 680u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (40u << 16) | 680u);
    if (ui681.page != PAGE683_SETTINGS) return 13u;
    pairSaved684 = 1u;
    pair684PendingValid = 1u;
    ui681_input(g_mock_win_h, 0x201u, 1u, (260u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (260u << 16) | 200u);
    if (pairSaved684 != 0u || pairWiped684 == 0u) return 14u;
    settings683.skipDeblock = 1u;
    return 0u;
}
/* The WinCE video and audio file mappings never alias. */
static AudRing683 g684_audio;
void *h684_map_view(unsigned size) {
    if (size == sizeof(g684_audio)) return &g684_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
unsigned h684_test_prios_and_gop_flush(void) {
    g684_prio_cnt = 0u;
    memset(&vid680, 0, sizeof(vid680));
    vid680.ring = &g_ring_storage;
    memset(vid680.ring, 0, sizeof(VidRing680));
    vid680.ring->magic = VID680_MAGIC;
    vid680.ring->cfg684.need_idr = 1u;
    vid680.ring->cfg684.skip_deblock = 1u;
    /* Push a P-frame directly and ensure vid683_worker_step drops it without opening edge264 */
    vid680.ring->slot[0].len = 16u;
    vid680.ring->slot[0].flags = 0u;
    vid680.ring->wr_seq = VID680_SLOTS;
    memset(&async683, 0, sizeof(async683));
    int stepped = vid683_worker_step();
    if (stepped != 1 || vid680.ring->rd_seq != VID680_SLOTS || vid680.ring->cfg683.asyncDrops != VID680_SLOTS || async683.swDec != 0) {
        return 100u;
    }
    /* Sync consumer must flush the full backlog too, including at uint32 wrap. */
    vid680.ring->rd_seq = 0xfffffffcu;
    vid680.ring->wr_seq = 4u;
    vid680_poll(g_mock_win_h);
    if (vid680.ring->rd_seq != 4u || vid680.waitIdr != VID680_SLOTS) return 102u;
    /* Test CeSetThreadPriority calls */
    vid683_async_start(1u);
    if (!aud683_open_ring(1u) || aud683.ring != &g684_audio) return 101u;
    aud683_start_worker();
    unsigned wp = vid680.ring->cfg684.worker_prio_ok;
    unsigned ap = vid680.ring->cfg684.aud_prio_ok;
    unsigned p0 = g684_prio_cnt > 0 ? g684_prio_log[0][1] : 0u;
    unsigned p1 = g684_prio_cnt > 1 ? g684_prio_log[1][1] : 0u;
    aud683_stop();
    vid683_async_stop();
    return (wp << 0) | (ap << 1) | ((p0 == 253u ? 1u : 0u) << 2) | ((p1 == 250u ? 1u : 0u) << 3);
}
unsigned h684_test_cancel_preparation(unsigned how) {
    extern unsigned g_reg_present;
    core = GetModuleHandleW(L"coredll.dll");
    if (!reg12()) return 2u;
    g_reg_present = owned12 = armed = stopping23 = 0u;
    len = g_saved_bytes = hasReport683 = menuSave684 = returnHomeAfterStop683 = 0u;
    memset(&ui681, 0, sizeof(ui681));
    snap = 0; liveMap = 0u;
    phase = PREPARE46; playing = 1u; ui681.page = PAGE683_CONNECTING;
    prepTickPhase46 = 1u;
    if (how == 0u) mock_dispatch_window(0x100u, 27u, 0u);
    else if (how == 1u) mock_dispatch_window(16u, 0u, 0u);
    else {
        mock_dispatch_window(0x201u, 1u, (410u << 16) | 420u);
        mock_dispatch_window(0x202u, 0u, (410u << 16) | 420u);
    }
    mock_dispatch_window(0x113u, 2u, 0u); /* stale prepare timer */
    return !playing && !snap && !stopping23 && !armed && preWiped46 &&
           phase == REMOVE && ui681.page == PAGE683_HOME && !g_saved_bytes;
}
unsigned h684_test_unplug_exit(unsigned how) {
    extern unsigned g_reg_present;
    core = GetModuleHandleW(L"coredll.dll");
    if (!reg12()) return 2u;
    len = 0u; owned12 = 0u; clean = 1u; g_reg_present = 0u;
    g_saved_bytes = 0u; hasReport683 = 0u; menuSave684 = 0u;
    g684_fail_report = (how == 1u);
    memset(&g_sess, 0, sizeof(g_sess));
    snap = (Snapshot *)&g_sess;
    h684_ui_init_carplay(2000u);
    stopCause23 = 0; returnHomeAfterStop683 = 0u;
    snap->gate = DONE12;
    g_sess.after.gate = DONE12;
    g_sess.after.step = 1u;
    g_sess.attempted = 1u;
    put(0xfeff);
    add(L"CEProbe 6.86 / callback test\r\n");
    if (how == 2u) ui683_handle_local(g_mock_win_h, QM683_REPORT);
    else if (how == 3u) ui683_handle_local(g_mock_win_h, QM683_DISCONNECT);
    else tick20(g_mock_win_h, 0);
    if (playing || !hasReport683 || cfgResult684.unplug_exits != (how < 2u)) return 3u;
    if (how == 3u)
        return (phase == REMOVE && !autoHome684 && !g_saved_bytes && !snap) ? 1u : 4u;
    if (how == 1u) {
        if (phase != RETURN_DISK || ui681.page != PAGE683_RETURN || autoHome684 || !note) return 5u;
        g684_fail_report = 0u;
        ui683_handle_local(g_mock_win_h, UI683_RET_SAVE);
    }
    if (phase != SAVED || ui681.page != PAGE683_SAVED || !g_saved_bytes) return 6u;
    if (!how) {
        if (!autoHome684 || (!clean
#ifdef NEXT685
        && !deferredCleanup685
#endif
    )) return 7u;
        g_tick = autoSince684 + 2999u;
        ui681_input(g_mock_win_h, 0x113u, 4u, 0u);
        if (phase != SAVED || !autoHome684) return 8u;
        g_tick++;
        ui681_input(g_mock_win_h, 0x113u, 4u, 0u);
    } else {
        if (autoHome684) return 9u;
        ui683_handle_local(g_mock_win_h, UI683_RET_HOME);
    }
    return (phase == REMOVE && ui681.page == PAGE683_HOME && !autoHome684 && !snap) ? 1u : 10u;
}
/* Stop the auto-start at the normal inventory guard: no device I/O in tests. */
static U inventoryCalls684;
static U no_usb684(U root, const C *key, U mode, U flags, U *out) {
    (void)root; (void)key; (void)mode; (void)flags; (void)out;
    ++inventoryCalls684;
    return 2u;
}
static U test_auto_start684(void) {
    OpenKey old = open_key;
    open_key = no_usb684;
    inventoryCalls684 = 0u;
    memset(&ui681, 0, sizeof(ui681));
    phase = REMOVE; playing = hasReport683 = 0u;
    g_tick = 0xffffff00u;
    pairSaved684 = 0u;
    mock_dispatch_window(1u, 0u, 0u);
    if (autoStart684) return 31u;
    pairSaved684 = 1u;
    mock_dispatch_window(1u, 0u, 0u);
    if (!autoStart684) return 32u;
    mock_dispatch_window(0x201u, 1u, 0u);
    mock_dispatch_window(0x202u, 0u, 0u);
    g_tick += 3000u;
    mock_dispatch_window(0x113u, 5u, 0u);
    if (autoStart684 || inventoryCalls684) return 33u;
    mock_dispatch_window(1u, 0u, 0u);
    g_tick += 2999u;
    mock_dispatch_window(0x113u, 5u, 0u);
    if (!autoStart684 || inventoryCalls684) return 34u;
    ++g_tick;
    mock_dispatch_window(0x113u, 5u, 0u);
    mock_dispatch_window(0x113u, 5u, 0u);
    open_key = old;
    note = 0;
    return (inventoryCalls684 == 1u && !playing && !autoStart684) ? 0u : 35u;
}
unsigned h684_test_pair_store(void) {
    core = GetModuleHandleW(L"coredll.dll");
    memset(&g_sess, 0, sizeof(g_sess));
    memset(&prep46, 0, sizeof(prep46));
    g684_pair_file_exists = g684_pair_tmp_exists = g684_pair_move_cnt = g684_pair_del_cnt = 0u;
    pairSaved684 = pairWrote684 = pairWiped684 = 0u;

    Pair46Pre *pre = &prep46.pre;
    pre->ready = 1u; pre->rootBits = 2048u;
    pre->plen = 128u; pre->qlen = 128u; pre->dpLen = 128u; pre->dqLen = 128u; pre->iqLen = 128u;
    pre->nlen = 256u; pre->elen = 3u;
    pre->rootDerLen = 300u; pre->hostDerLen = 310u;
    memset(pre->rootPriv, 0x33, 640u);
    memset(pre->rootPub, 0x44, 259u);
    memset(pre->rootDer, 0x55, 300u);
    memset(pre->hostDer, 0x66, 310u);
    memcpy(pre->hostId, "11111111-2222-4333-8444-555555555555", 37u);
    memcpy(pre->systemBuid, "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", 37u);
    pair684_snapshot_from_prep();

    Session20 *x = (Session20 *)&g_sess;
    x->pairOut684.devPubFmt = 2u;
    x->pairOut684.devPubDerLen = 294u;
    x->pairOut684.devDerLen = 320u;
    memset(x->pairOut684.devPubDer, 0x77, 294u);
    x->pairOut684.ready = 1u;
    pair684_commit_if_ready(x);
    if (!pairWrote684 || !pairSaved684 || g684_pair_move_cnt != 1u || !g684_pair_file_exists) return 10u;
    if (!all_zero46((const volatile B *)&x->pairOut684, sizeof(x->pairOut684))) return 11u;
    if (!all_zero46((const volatile B *)&pair684Pending, sizeof(pair684Pending))) return 12u;

    U launch = test_auto_start684();
    if (launch) return launch;
    /* Reload and verify cached flags + fresh seed */
    memset(&prep46, 0, sizeof(prep46));
    if (!pair684_load_into_prep()) return 13u;
    if (prep46.pre.pair684Cached != 1u || prep46.pre.devPubDerLen684 != 294u || prep46.pre.devPubFmt684 != 2u) return 14u;
    if (prepRootMs46 != 0u || prepHostMs46 != 0u) return 15u;

    /* A failed staging write must not damage the valid DAT. */
    x->pairOut684.devPubFmt = 2u;
    x->pairOut684.devPubDerLen = 294u;
    x->pairOut684.devDerLen = 320u;
    memset(x->pairOut684.devPubDer, 0x44, 294u);
    x->pairOut684.ready = 1u;
    g684_fail_pair_tmp = 1u;
    pairWrote684 = 0u;
    pair684_commit_if_ready(x);
    g684_fail_pair_tmp = 0u;
    if (pairWrote684 || g684_pair_tmp_exists || !pair684_exists() || pair684PendingValid) return 18u;
    if (g684_pair_move_cnt != 1u || !pair684_load_into_prep() || prep46.pre.devPubDer684[0] != 0x77u) return 19u;
    /* Corrupt CRC32 -> must reject */
    g684_pair_file[20] ^= 0xffu;
    memset(&prep46, 0, sizeof(prep46));
    if (pair684_load_into_prep() != 0) return 16u;

    /* Re-save and forget -> zero-overwrite + delete */
    g684_pair_file[20] ^= 0xffu;
    g684_fail_pair_delete = 1u;
    if (pair684_forget() || pairWiped684) return 20u;
    g684_fail_pair_delete = 0u;
    if (!pair684_forget()) return 21u;
    if (pairSaved684 != 0u || g684_pair_file_exists != 0u || g684_pair_del_cnt < 1u) return 17u;
    return 0u;
}
unsigned h684_emit_report_mode(unsigned mode, unsigned force_compact, unsigned perm_mode) {
    len = 0u; g_saved_bytes = 0u; hasReport683 = 0u;
    memset(&g_sess, 0, sizeof(g_sess));
    snap = (Snapshot *)&g_sess;
    Session20 *x = session20();
    Timing640Stat *tm = &x->timing640;
    if (mode == 1u) {
        (void)h_emit_report_mode(1u, force_compact);
        len = 0u; g_saved_bytes = 0u;
        for (U i = 0; i < NET682_COUNT; i++) tm->net682[i] = 0xffffffffu;
        for (U i = 0; i < NET683_COUNT; i++) tm->net683[i] = 0xffffffffu;
        for (U i = 0; i < NET684_COUNT; i++) tm->net684[i] = 0xffffffffu;
        cfgResult683.menuOpens = cfgResult683.menuResumes = cfgResult683.asyncDecOk = cfgResult683.asyncDrops = 0xffffffffu;
        cfgResult683.waveOpenOk = 1u; cfgResult683.waveOpenErr = cfgResult683.waveBufsOut = cfgResult683.waveUnderruns = cfgResult683.audDuckEvents = 0xffffffffu;
        cfgResult684.skip_deblock = 1u; cfgResult684.worker_prio_ok = 1u; cfgResult684.aud_prio_ok = 1u;
        cfgResult684.pair_saved = 1u; cfgResult684.pair_wrote = 1u; cfgResult684.pair_wiped = 0xffffffffu;
        cfgResult684.triple_tap_menu = 0xffffffffu; cfgResult684.swipe_menu = 0xffffffffu; cfgResult684.unplug_exits = 1u;
        put(0xfeff);
        add(L"CEProbe 6.86 / 05AC:12A8 / low-res 480x288 + audio-take + usb-prompt / SD\r\n");
        add(L"Launcher exited; drive marker OK\r\n");
        field(L"localUsbCount=", 160u); add(L"\r\n");
        host15();
        finish12(g_mock_win_h, L"videoTimerFailed");
        clean = 1u; regcode = 0u; dllGone = 1u;
        save_report683(g_mock_win_h);
        return g_saved_bytes;
    }
    (void)h_emit_report_mode(2u, force_compact);
    len = 0u; g_saved_bytes = 0u;
    tm->postm4_658[P658_WindowMs] = perm_mode ? 0u : 120000u;
    tm->net682[N682_ScrSegTotal] = 20u; tm->net682[N682_ScrSegInOrder] = 15u;
    tm->net682[N682_ScrSegBehind] = 1u; tm->net682[N682_ScrSegAhead] = 4u;
    tm->net682[N682_ScrOoseqHit] = 4u;
    tm->net682[N682_ScrFirstStallMs] = 15200u; tm->net682[N682_ScrLastStallMs] = 21000u;
    tm->net682[N682_ScrLastDelta] = 5760u;
    tm->net682[N682_ScrLastInfo] = (N682_DIR_AHEAD << 24) | (0x18u << 16) | 1440u;
    tm->net682[N682_NcmMaxUsbBytes] = 16384u;
    tm->net683[N683_UsbReadSz] = 16384u;
    tm->net683[N683_AudSetup100] = 1u; tm->net683[N683_AudSetup101] = 1u;
    tm->net683[N683_AudRxPkts] = 100u; tm->net683[N683_AudDecOk] = 98u;
    tm->net683[N683_AudDecFail] = 2u; tm->net683[N683_AudDropFull] = 1u;
    tm->net683[N683_AudCtrlPkts] = 5u; tm->net683[N683_AudLastRate] = 44100u;
    tm->net683[N683_AudLastCh] = 2u; tm->net683[N683_NightModeTx] = 1u;
    tm->net683[N683_ModeFlags] = (perm_mode ? 1u : 0u) | 2u | 4u | 8u;
    tm->net684[N684_GopDrops] = 3u; tm->net684[N684_ForceKfTx] = 2u;
    tm->net684[N684_ChangeModesTx] = 0u; tm->net684[N684_AudBufSz] = 44100u;
    tm->net684[N684_AudOwnerPhone] = 1u; tm->net684[N684_PairFastTry] = 1u;
    tm->net684[N684_PairFastOk] = 1u; tm->net684[N684_PairFallback] = 0u;
    tm->net684[N684_Flags] = N684_F_GOP_BROKEN | N684_F_INFO_AUDIO_RES | N684_F_AUD_BUF_SENT;
    cfgResult683.menuOpens = 2u; cfgResult683.menuResumes = 1u;
    cfgResult683.asyncDecOk = 11u; cfgResult683.asyncDrops = 3u;
    cfgResult683.waveOpenOk = 1u; cfgResult683.waveOpenErr = 0u;
    cfgResult683.waveBufsOut = 42u; cfgResult683.waveUnderruns = 0u; cfgResult683.audDuckEvents = 1u;
    cfgResult684.skip_deblock = 1u; cfgResult684.worker_prio_ok = 1u; cfgResult684.aud_prio_ok = 1u;
    cfgResult684.pair_saved = 1u; cfgResult684.pair_wrote = 0u; cfgResult684.pair_wiped = 0u;
    cfgResult684.triple_tap_menu = 1u; cfgResult684.swipe_menu = 1u; cfgResult684.unplug_exits = 1u;
    put(0xfeff);
    add(L"CEProbe 6.86 / 05AC:12A8 / low-res 480x288 + audio-take + usb-prompt / SD\r\n");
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
    save_report683(g_mock_win_h);
    return g_saved_bytes;
}
'''

_EDGE684_CACHE = None


def _get_edge_objs():
    global _EDGE684_CACHE
    if _EDGE684_CACHE is None:
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="edge684_ut_"))
        _EDGE684_CACHE = build_sd686.edge264_objects(td)
    return _EDGE684_CACHE


@arm_profile()
def _build_swap684_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap684_ut_"))
    (td / "observer686.h").write_text("static const unsigned char observer686[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 687))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 687)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_684_mocks = (
        EXTRA_682_SHIMS_C + "\n"
        "extern unsigned h684_mock_set_prio(unsigned, int);\n"
        "extern unsigned h684_mock_move_file(const __WCHAR_TYPE__ *, const __WCHAR_TYPE__ *);\n"
        "extern unsigned h684_mock_del_file(const __WCHAR_TYPE__ *);\n"
        "static unsigned mock684_CreateThread(void *a, unsigned b, unsigned (*fn)(void *), void *c, unsigned d, unsigned *e) {\n"
        "  (void)a; (void)b; (void)fn; (void)c; (void)d; if (e) *e = 1; return 0x8881u;\n"
        "}\n"
        "static unsigned mock684_WaitForSingleObject(unsigned h, unsigned ms) { (void)h; (void)ms; return 0; }\n"
        "static unsigned mock684_CryptAcquireContextW(unsigned *h, const __WCHAR_TYPE__ *a, const __WCHAR_TYPE__ *b, unsigned c, unsigned d) {\n"
        "  (void)a; (void)b; (void)c; (void)d; *h = 0x9991u; return 1u;\n"
        "}\n"
        "static unsigned mock684_CryptGenRandom(unsigned h, unsigned n, unsigned char *buf) {\n"
        "  (void)h; for (unsigned i=0; i<n; i++) buf[i] = (unsigned char)(0xa5u ^ (i * 13u)); return 1u;\n"
        "}\n"
        "static unsigned mock684_CryptReleaseContext(unsigned h, unsigned f) { (void)h; (void)f; return 1u; }\n"
        "static unsigned mock684_wave_ok(void) { return 0u; }\n"
        "void Sleep(unsigned ms) { (void)ms; }\n"
    )
    mock_cf = """U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {
    (void)b; (void)c; (void)e; (void)f;
    if (wstr_ends(p, L"PAIR684.DAT")) {
        if ((a & 0x40000000u) != 0u) {
            if (d == 3u && !g684_pair_file_exists) return BAD;
            g684_fd_kind = 10u; g684_fd_pos = 0u; g684_pair_file_len = 0u; g684_pair_file_exists = 1u;
            return 0x7010u;
        }
        if (!g684_pair_file_exists) return BAD;
        g684_fd_kind = 10u; g684_fd_pos = 0u; return 0x7010u;
    }
    if (wstr_ends(p, L"PAIR684.TMP")) {
        if ((a & 0x40000000u) != 0u) {
            if (d == 3u && !g684_pair_tmp_exists) return BAD;
            g684_fd_kind = 11u; g684_fd_pos = 0u; g684_pair_tmp_len = 0u; g684_pair_tmp_exists = 1u;
            return 0x7011u;
        }
        if (!g684_pair_tmp_exists) return BAD;
        g684_fd_kind = 11u; g684_fd_pos = 0u; return 0x7011u;
    }
    g684_fd_kind = 0u;
    if ((a & 0x40000000u) != 0u) { g_saved_bytes = 0u; g_read_pos = 0u; g_read_kind = 2u; }
    else if (wstr_ends(p, L"CP10.ID")) { g_read_kind = 1u; g_marker_pos = 0u; }
    else { g_read_kind = 2u; g_read_pos = 0u; }
    return 0x7001u;
}"""
    patched = SWAP_MOCKS_C
    patched = patched.replace(
        "U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {",
        "extern unsigned g684_pair_file_exists, g684_pair_tmp_exists, g684_pair_file_len, g684_pair_tmp_len, g684_fd_kind, g684_fd_pos;\n"
        "extern unsigned char g684_pair_file[4096], g684_pair_tmp[4096];\n"
        "U CreateFileW_orig(const C *p, U a, U b, void *c, U d, U e, void *f) {",
    )
    patched = patched.replace(
        "U ReadFile(U h, void *buf, U n, U *got, void *ov) {",
        "U ReadFile_orig(U h, void *buf, U n, U *got, void *ov) {",
    )
    patched = patched.replace(
        "U WriteFile(U h, const void *buf, U n, U *putn, void *ov) {",
        "U WriteFile_orig(U h, const void *buf, U n, U *putn, void *ov) {",
    )
    patched = patched.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"CeSetThreadPriority")) return (void *)h684_mock_set_prio;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock684_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)Sleep;\n'
        '    if (wstr_eq(name, L"MoveFileW")) return (void *)h684_mock_move_file;\n'
        '    if (wstr_eq(name, L"DeleteFileW")) return (void *)h684_mock_del_file;\n'
        '    if (wstr_eq(name, L"CryptAcquireContextW")) return (void *)mock684_CryptAcquireContextW;\n'
        '    if (wstr_eq(name, L"CryptGenRandom")) return (void *)mock684_CryptGenRandom;\n'
        '    if (wstr_eq(name, L"CryptReleaseContext")) return (void *)mock684_CryptReleaseContext;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"waveOutPrepareHeader")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"waveOutWrite")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"waveOutUnprepareHeader")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"waveOutReset")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"waveOutClose")) return (void *)mock684_wave_ok;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace(
        "void *LocalAlloc(unsigned int flags, unsigned int bytes) { (void)flags; (void)bytes; return 0; }\n"
        "void *LocalFree(void *ptr) { (void)ptr; return 0; }",
        "static unsigned char g684_heap[16u * 1024u * 1024u] __attribute__((aligned(64)));\n"
        "static unsigned g684_heap_off = 0u;\n"
        "void *LocalAlloc(unsigned int flags, unsigned int bytes) {\n"
        "    (void)flags; unsigned sz = (bytes + 63u) & ~63u; if (!sz) sz = 64u;\n"
        "    if (g684_heap_off + sz > sizeof(g684_heap)) return 0;\n"
        "    void *p = g684_heap + g684_heap_off; g684_heap_off += sz; memset(p, 0, sz); return p;\n"
        "}\n"
        "void *LocalFree(void *mem) { (void)mem; return 0; }",
    )
    assert patched.count("return g_ring_ptr;") == 1
    patched = patched.replace("return g_ring_ptr;", "extern void *h684_map_view(U); return h684_map_view(d);")
    patched = patched.replace("void *GetProcAddressW", extra_684_mocks + "\nvoid *GetProcAddressW")
    shims_c.write_text(patched, encoding="utf-8")

    # Define overriding CreateFileW/ReadFile/WriteFile in harness (after EXTRA_684_HARNESS_C sees globals)
    io_overrides = r'''
U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {
    if (wstr_ends(p, L"PAIR684.DAT")) {
        if ((a & 0x40000000u) != 0u) {
            if (d == 3u && !g684_pair_file_exists) return BAD;
            g684_fd_kind = 10u; g684_fd_pos = 0u; g684_pair_file_len = 0u; g684_pair_file_exists = 1u;
            return 0x7010u;
        }
        if (!g684_pair_file_exists) return BAD;
        g684_fd_kind = 10u; g684_fd_pos = 0u; return 0x7010u;
    }
    if (wstr_ends(p, L"PAIR684.TMP")) {
        if ((a & 0x40000000u) != 0u) {
            if (d == 3u && !g684_pair_tmp_exists) return BAD;
            g684_fd_kind = 11u; g684_fd_pos = 0u; g684_pair_tmp_len = 0u; g684_pair_tmp_exists = 1u;
            return 0x7011u;
        }
        if (!g684_pair_tmp_exists) return BAD;
        g684_fd_kind = 11u; g684_fd_pos = 0u; return 0x7011u;
    }
    g684_fd_kind = 0u;
    if (g684_fail_report && (a & 0x40000000u)) return BAD;
    return CreateFileW_orig(p, a, b, c, d, e, f);
}
U ReadFile(U h, void *buf, U n, U *got, void *ov) {
    if (h == 0x7010u || h == 0x7011u) {
        unsigned char *src = (h == 0x7010u) ? g684_pair_file : g684_pair_tmp;
        unsigned slen = (h == 0x7010u) ? g684_pair_file_len : g684_pair_tmp_len;
        unsigned take = (g684_fd_pos < slen) ? (slen - g684_fd_pos) : 0u;
        if (take > n) take = n;
        if (take) memcpy(buf, src + g684_fd_pos, take);
        g684_fd_pos += take;
        if (got) *got = take;
        return 1u;
    }
    return ReadFile_orig(h, buf, n, got, ov);
}
U WriteFile(U h, const void *buf, U n, U *wrote, void *ov) {
    if (h == 0x7011u && g684_fail_pair_tmp) return 0u;
    if (h == 0x7010u || h == 0x7011u) {
        unsigned char *dst = (h == 0x7010u) ? g684_pair_file : g684_pair_tmp;
        if (g684_fd_pos + n > sizeof(g684_pair_file)) return 0u;
        memcpy(dst + g684_fd_pos, buf, n);
        g684_fd_pos += n;
        if (h == 0x7010u && g684_fd_pos > g684_pair_file_len) g684_pair_file_len = g684_fd_pos;
        if (h == 0x7011u && g684_fd_pos > g684_pair_tmp_len) g684_pair_tmp_len = g684_fd_pos;
        if (wrote) *wrote = n;
        return 1u;
    }
    return WriteFile_orig(h, buf, n, wrote, ov);
}
'''
    # Put wstr_ends helper declaration + io_overrides right in harness after EXTRA_684_HARNESS_C
    # Wait: wstr_ends is static in shims.c, so define a tiny wstr_ends local in harness
    wstr_ends_def = (
        "static int wstr_ends(const C *s, const C *suf) {\n"
        "  U n=0,m=0; while(s[n]) n++; while(suf[m]) m++; if(m>n) return 0;\n"
        "  for(U i=0;i<m;i++) if(s[n-m+i]!=suf[i]) return 0; return 1;\n"
        "}\n"
        "extern U CreateFileW_orig(const C*,U,U,void*,U,U,void*);\n"
        "extern U ReadFile_orig(U,void*,U,U*,void*);\n"
        "extern U WriteFile_orig(U,const void*,U,U*,void*);\n"
    )
    main_c = td / "harness.c"
    main_c.write_text(
        SWAP_HARNESS_C.replace("ui681.confirm", "ui681.menuOpen")
        + "\n" + wstr_ends_def + "\n" + EXTRA_684_HARNESS_C + "\n" + io_overrides,
        encoding="utf-8",
    )
    shims_o = td / "shims.o"
    main_o = td / "harness.o"
    build.compile_arm(shims_c, shims_o, "-I", str(ROOT), "-I", str(ROOT / "net633"),
                      "-I", str(ROOT / "driver/iphone/edge264_wince"),
                      "-ffunction-sections", "-fdata-sections", "-Wno-unused-function")
    build.compile_arm(main_c, main_o, *media, "-Wno-unused-function")

    elf = td / "swap684.elf"
    keep_syms = [
        "h684_get_defaults", "h684_ui_init_carplay", "h684_ui_msg", "h684_ui_poll",
        "h684_ui_close_menu", "h684_ui_test_settings_adv",
        "h684_test_prios_and_gop_flush", "h684_test_unplug_exit",
        "h684_test_pair_store", "h684_emit_report_mode", "h684_test_cancel_preparation",
        "h_saved_ptr", "h_report_ptr",
        "h684_mock_set_prio", "h684_mock_move_file", "h684_mock_del_file",
        "g684_pair_file_exists", "g684_pair_tmp_exists", "g684_pair_file_len",
        "g684_pair_tmp_len", "g684_fd_kind", "g684_fd_pos",
        "g684_pair_file", "g684_pair_tmp",
    ]
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    edge_objs = _get_edge_objs()
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h684_get_defaults",
        *[arg for s in keep_syms for arg in ("-u", s)],
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------
class TestNet684Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net684_dll()

    def test_info684_and_cmd684_bplists(self):
        info_raw = _extract_c_array(ROOT / "net633/info686_bplist.h", "info686_bplist")
        info = plistlib.loads(info_raw)
        res_ids = [r["resourceID"] for r in info["modes"]["resources"]]
        self.assertEqual(info["displays"][0]["widthPixels"], 480)
        self.assertEqual(info["displays"][0]["heightPixels"], 288)
        self.assertEqual(res_ids, [1, 2])
        self.assertEqual(info_raw.count(b"00:11:22:33:44:55"), 1)
        m = re.search(r"#define INFO686_MAC_OFFSET (\d+)u", (ROOT / "net633/info686_bplist.h").read_text())
        self.assertEqual(int(m.group(1)), info_raw.index(b"00:11:22:33:44:55"))

        fkf = plistlib.loads(_extract_c_array(ROOT / "net633/cmd678.h", "force_key_frame_uuid_684_bplist"))
        self.assertEqual(fkf, {"type": "forceKeyFrame", "params": {"uuid": "e5f7a68d-7b0f-4305-984b-974f677a150b"}})

        cm = plistlib.loads(_extract_c_array(ROOT / "net633/cmd686_bplist.h", "change_modes_audio_take_686_bplist"))
        self.assertEqual(cm, {"type": "changeModes", "params": {"resources": [{"resourceID": 2, "transferType": 1}]}})

    def test_setup684_audio_buffer_size(self):
        m = Model684(self.dll_path, attach_ring=False)
        req = plistlib.dumps({
            "streams": [
                {"type": 110, "streamConnectionID": 111},
                {"type": 100, "streamConnectionID": 222, "audioFormat": 2048, "audioType": "media"},
                {"type": 101, "streamConnectionID": 333, "audioFormat": 64, "audioType": "default"},
            ]
        }, fmt=plistlib.FMT_BINARY)
        out_ptr = m.alloc(b"\x00" * 512)
        out_len = m.call("ut684_setup_reply", m.alloc(req), len(req), out_ptr, 512) & 0xffffffff
        parsed = plistlib.loads(bytes(m.mu.mem_read(out_ptr, out_len)))
        self.assertEqual(parsed, {
            "streams": [
                {"dataPort": 7003, "type": 110},
                {"audioBufferSize": 44100, "controlPort": 7005, "dataPort": 7004, "streamConnectionID": 222, "type": 100},
                {"audioBufferSize": 12000, "controlPort": 7007, "dataPort": 7006, "streamConnectionID": 333, "type": 101},
            ]
        })

    def test_gop_guard_modes_and_ev_commands(self):
        m = Model684(self.dll_path, attach_ring=True)
        cfg683_off = m.call("sim684_base", 2) & 0xffffffff
        cfg684_off = m.call("sim684_base", 3) & 0xffffffff
        # Enable audio in cfg683
        m.mu.mem_write(m.ring_ptr + cfg683_off + 4, struct.pack("<I", 1))
        m.call("vid680_set_ring", m.ring_ptr)

        # Verify modesChanged audio ownership detector
        mc_owned = plistlib.dumps({"type": "modesChanged", "params": {"resources": [{"resourceID": 2, "entity": 1}]}}, fmt=plistlib.FMT_BINARY)
        mc_other = plistlib.dumps({"type": "modesChanged", "params": {"resources": [{"resourceID": 2, "entity": 2}]}}, fmt=plistlib.FMT_BINARY)
        self.assertEqual(m.call("ut684_check_audio_owner", m.alloc(mc_owned), len(mc_owned)) & 0xffffffff, 1)
        self.assertEqual(m.call("ut684_check_audio_owner", m.alloc(mc_other), len(mc_other)) & 0xffffffff, 0)

        # Verify HAP-encrypted forceKeyFrame(uuid) and changeModes(resourceID=2, transferType=2)
        ev_key = bytes(range(32))
        wp = m.alloc(b"\x00" * 300)
        wn1 = m.call("ut684_seal_fkf", m.alloc(ev_key), wp, 300) & 0xffffffff
        pt1, _ = hap_open_frames(ev_key, 0, bytes(m.mu.mem_read(wp, wn1)))
        _, b1 = extract_rtsp_reply(pt1)
        self.assertEqual(plistlib.loads(b1)["params"]["uuid"], "e5f7a68d-7b0f-4305-984b-974f677a150b")
        wn2 = m.call("ut684_seal_cm", m.alloc(ev_key), wp, 300) & 0xffffffff
        pt2, _ = hap_open_frames(ev_key, 0, bytes(m.mu.mem_read(wp, wn2)))
        _, b2 = extract_rtsp_reply(pt2)
        self.assertEqual(plistlib.loads(b2), {"type": "changeModes", "params": {"resources": [{"resourceID": 2, "transferType": 2}]}})

        # Fill 8-slot ring, push 9th P-frame -> need_idr=1, P-frames skipped, fresh IDR clears need_idr=0
        avcc_p = struct.pack(">I", 4) + b"\x41\x9a\x22\x33"
        avcc_i = struct.pack(">I", 4) + b"\x65\x88\x84\x00"
        pp = m.alloc(avcc_p)
        pi = m.alloc(avcc_i)
        for _ in range(8):
            self.assertGreater(m.call("ut684_push_avcc", m.ring_ptr, pp, len(avcc_p), 4, 0) & 0xffffffff, 0)
        # 9th P-frame overflows -> need_idr=1, force_kf_gen=1
        self.assertEqual(m.call("ut684_push_avcc", m.ring_ptr, pp, len(avcc_p), 4, 0) & 0xffffffff, 0)
        need_idr, fkf_gen, gop_drops = struct.unpack("<III", m.mu.mem_read(m.ring_ptr + cfg684_off, 12))
        self.assertEqual(need_idr, 1)
        self.assertEqual(fkf_gen, 1)
        self.assertGreaterEqual(gop_drops, 1)
        # Drain ring; P-frame MUST still be skipped while need_idr==1
        m.mu.mem_write(m.ring_ptr + 8, struct.pack("<I", 8))  # rd_seq = 8
        self.assertEqual(m.call("ut684_push_avcc", m.ring_ptr, pp, len(avcc_p), 4, 0) & 0xffffffff, 0)
        # Live event-channel integration: RECORD + modesChanged -> changeModes transmitted; GOP drop -> forceKeyFrame
        ev = TcpConn(m, 51001, 7001, 0x2000)
        scr = TcpConn(m, 51002, 7003, 0x3000)
        ev.connect()
        scr.connect()
        m.call("ut684_ev_key", m.alloc(ev_key))
        m.call("ut684_info_sent")
        m.call("ut684_audio_buf", 44100)
        m.call("ut684_record_seen")
        m.call("ut684_ctrl_cmd", m.alloc(mc_owned), len(mc_owned))
        m.step(dt=10)
        m.step(dt=10)
        ev_wire = ev.drain_rx()
        ev_plain, ev_nonce = hap_open_frames(ev_key, 0, ev_wire)
        self.assertIn(b"changeModes", ev_plain)  # 6.86 explicitly requests MainAudio
        self.assertIn(b"forceKeyFrame", ev_plain)
        n684 = m.n684()
        self.assertGreaterEqual(n684[0], 2)   # GopDrops
        self.assertGreaterEqual(n684[1], 1)   # ForceKfTx
        self.assertEqual(n684[2], 1)          # 6.86 take command sent
        self.assertEqual(n684[3], 44100)      # AudBufSz
        self.assertEqual(n684[4], 1)          # AudOwnerPhone
        self.assertEqual(n684[8] & 0x7, 0x7)  # GOP_BROKEN | INFO_AUDIO_RES | AUD_BUF_SENT
        self.assertEqual(n684[1], 1)
        m.step(dt=1600)
        self.assertEqual(m.n684()[1], 1)  # no extra startup request or busy retry
        m.step(dt=1500)
        self.assertEqual(m.n684()[1], 2)  # first IDR did not arrive
        self.assertEqual(m.n684()[2], 1)
        # Fresh IDR clears need_idr=0 and succeeds
        self.assertGreater(m.call("ut684_push_avcc", m.ring_ptr, pi, len(avcc_i), 4, 1) & 0xffffffff, 0)
        self.assertEqual(struct.unpack("<I", m.mu.mem_read(m.ring_ptr + cfg684_off, 4))[0], 0)

        m.step(dt=3100)
        self.assertEqual(m.n684()[1], 2)  # recovered: stop requesting
        self.assertGreater(m.call("ut684_push_avcc", m.ring_ptr, pp, len(avcc_p), 4, 0) & 0xffffffff, 0)

    @arm_profile()
    def test_touch_delay_boundary_and_release(self):
        from test_sd681 import NET_HARNESS_C, LIBC_STUB_C, _link_arm
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="touch684_"))
        lib = ROOT / ".build/bear46/bearssl-0.6"
        src = td / "touch.c"
        src.write_text(NET_HARNESS_C + """
unsigned h_queue_age(void) { return M681(&g_ring.input681, QueueMax); }
unsigned h_expired(void) { return M681(&g_ring.input681, Expired); }
""", encoding="utf-8")
        stub = td / "stub.c"
        stub.write_text(LIBC_STUB_C, encoding="ascii")
        objects = []
        for unit in (src, stub, lib / "src/symcipher/chacha20_ct.c", lib / "src/symcipher/poly1305_ctmul32.c"):
            obj = td / (unit.stem + ".o")
            build.compile_arm(unit, obj, "-DNET682", "-DNET683", "-DNET684",
                              "-O2", "-ffunction-sections", "-fdata-sections",
                              "-I", str(ROOT), "-I", str(ROOT / "net633"),
                              "-I", str(lib / "inc"), "-I", str(lib / "src"))
            objects.append(obj)
        elf = td / "touch.elf"
        _link_arm(objects, elf, "h_reset_all")
        net = ArmElf(elf)
        # t681_ms reserves 0 for "absent" and reports the origin as 1.
        # Enqueue after the origin, also crossing the WinCE tick wrap.
        for origin in (1000, 0xfffffff0):
            start = origin + 10
            for delay in (3500, 4000, 4001, 4500):
                with self.subTest(origin=origin, delay=delay):
                    net.call("h_reset_all", origin)
                    net.call("h_pump", 1, 0)
                    net.call("h_set_tick", start)
                    self.assertEqual(net.call("h_put", 1, 1, 123, 100), 1)
                    net.call("h_set_tick", (start + delay) & 0xffffffff)
                    self.assertEqual(net.call("h_pump", 1, 0), int(delay <= 4000))
                    self.assertEqual(net.call("h_queue_age"), delay)
                    self.assertEqual(net.call("h_expired"), int(delay > 4000))
                    if delay <= 4000:
                        # Stale MOVE must not prevent delivery of the matching UP.
                        self.assertEqual(net.call("h_put", 1, 2, 124, 100), 1)
                        self.assertEqual(net.call("h_put", 1, 3, 124, 100), 1)
                        net.call("h_set_tick", (start + delay + 5000) & 0xffffffff)
                        self.assertEqual(net.call("h_pump", 1, 0), 1)
                        self.assertEqual(net.call("h_expired"), 1)
                        self.assertEqual(net.call("h_pump", 1, 0), 2)
                        self.assertEqual(net.call("h_queue_age"), 5000)
                    self.assertEqual(net.call("h_get_stat", 9), 0)


class TestEdge264Armv5te(unittest.TestCase):
    def test_armv5te_speed_and_quality(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264v5_ut_"))
        e_objs = build_sd686.edge264_objects(td)
        aus, ref_frames, _ = _make_high_l31_sample(800, 480, 4)
        blob = bytearray()
        for au in aus:
            nals = _split_annexb_nals(au)
            blob += struct.pack("<I", len(nals))
            for nal in nals:
                blob += struct.pack("<I", len(nal)) + nal
        blob += struct.pack("<I", 0)
        blob = bytes(blob)

        bench_c = td / "b.c"
        bench_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n#include "edge264.h"\n'
            'extern volatile unsigned edge264_skip_deblock;\n'
            'extern void *edge264_wince_aligned_alloc(size_t, size_t);\n'
            'extern void edge264_wince_free(void *);\n'
            'static unsigned char heap[12*1024*1024]; static size_t hpos=0;\n'
            'void *LocalAlloc(unsigned f, unsigned n) { (void)f; n=(n+15u)&~15u; if(hpos+n>sizeof(heap)) return 0; void *p=heap+hpos; hpos+=n; memset(p,0,n); return p; }\n'
            'void *LocalFree(void *p) { (void)p; return 0; }\n'
            'static void *my_a(void *c, size_t s, size_t al, const Edge264Format *fmt, void **r) { (void)c;(void)fmt; void *p=edge264_wince_aligned_alloc(al,s); if(r)*r=p; return p; }\n'
            'static void my_f(void *c, void *p, void *r) { (void)c;(void)r; edge264_wince_free(p); }\n'
            'void __aeabi_memclr4(void *d, size_t n) { memset(d,0,n); }\n'
            'void __aeabi_memclr(void *d, size_t n) { memset(d,0,n); }\n'
            'void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d,s,n); }\n'
            'static uint8_t out_y[4][800*480];\n'
            'static uint32_t rd32(const uint8_t *p){ return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }\n'
            'int run_dec(const uint8_t *b, uint32_t blen, unsigned skip_db) {\n'
            '  static const uint8_t aud[2]={0x09u,0xf0u};\n'
            '  hpos=0; edge264_skip_deblock=skip_db;\n'
            '  Edge264Settings s; memset(&s,0,sizeof(s)); s.alloc_cb=my_a; s.free_cb=my_f; s.n_threads=1; s.max_level=31;\n'
            '  Edge264Decoder *d=0; if(edge264_open(&d,&s)!=0||!d) return -1;\n'
            '  uint32_t off=0, fi=0; Edge264Frame fr;\n'
            '  while(off+4<=blen){\n'
            '    uint32_t nn=rd32(b+off); off+=4; if(!nn) break; int vcl=0;\n'
            '    for(uint32_t k=0;k<nn;k++){ uint32_t nl=rd32(b+off); off+=4; uint8_t nt=b[off]&0x1fu; edge264_decode_nal(d,b+off,nl,0,0); if(nt==1||nt==5) vcl=1; off+=nl; }\n'
            '    if(vcl) edge264_decode_nal(d,aud,2,0,0);\n'
            '    while(edge264_get_frame(d,&fr)==0){ if(fi<4&&fr.samples[0]){ for(int y=0;y<480;y++) memcpy(out_y[fi]+y*800, fr.samples[0]+y*fr.fmt.stride_Y, 800); fi++; } }\n'
            '  }\n'
            '  edge264_close(&d); return (int)fi;\n'
            '}\n',
            encoding="ascii",
        )
        bo = td / "b.o"
        build_sd686._compile_edge264_unit_v5(bench_c, bo, [
            "-I", str(ROOT / "driver/iphone/edge264_wince"), "-I", str(ROOT / ".tools/edge264"),
        ])
        rt_ut_o = td / "edge264_rt_ut.o"
        build_sd686._compile_edge264_unit_v5(
            ROOT / "driver/iphone/edge264_wince/edge264_rt.c", rt_ut_o,
            ["-Wall", "-Werror", "-I", str(ROOT / "driver/iphone/edge264_wince")],
        )
        elf = td / "bench.elf"
        subprocess.run([
            str(build.zig), "ld.lld", "--image-base=0x00100000", "--entry=run_dec",
            "--gc-sections", "-u", "run_dec", "-u", "out_y",
            str(bo), str(e_objs[0]), str(rt_ut_o), "-o", str(elf),
        ], check=True)
        # Run both skip_db=0 and skip_db=1 in Unicorn and count instructions
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_BLOCK
        from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
        data = elf.read_bytes()
        e_phoff = struct.unpack_from("<I", data, 28)[0]
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from("<HHHHH", data, 42)
        syms = {}
        for i in range(e_shnum):
            if struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 4)[0] == 2:
                so = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 16)[0]
                ss = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 20)[0]
                sl = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 24)[0]
                stro = struct.unpack_from("<I", data, e_shoff + sl * e_shentsize + 16)[0]
                for off in range(so, so + ss, 16):
                    stn, stv, _ = struct.unpack_from("<III", data, off)
                    nm = data[stro + stn:data.index(b"\x00", stro + stn)].decode("ascii", "replace")
                    if nm:
                        syms[nm] = stv

        def run_one(skip_db):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            segs, mina, maxa = [], 1 << 32, 0
            for i in range(e_phnum):
                pt, po, pv, _, pf, pm = struct.unpack_from("<IIIIII", data, e_phoff + i * e_phentsize)
                if pt == 1 and pm:
                    segs.append((po, pv, pf))
                    mina = min(mina, pv)
                    maxa = max(maxa, pv + pm)
            mb = mina & ~0xfff
            ms = (maxa - mb + 0xffff) & ~0xffff
            uc.mem_map(mb, ms)
            sb = (mb + ms + 0x100000) & ~0xffff
            uc.mem_map(sb, 1024 * 1024)
            for po, pv, pf in segs:
                if pf:
                    uc.mem_write(pv, data[po:po + pf])
            ca = sb + 0x10000
            uc.mem_write(ca, blob)
            uc.reg_write(UC_ARM_REG_SP, sb + 0xf0000)
            uc.reg_write(UC_ARM_REG_LR, sb)
            uc.reg_write(UC_ARM_REG_R0, ca)
            uc.reg_write(UC_ARM_REG_R1, len(blob))
            uc.reg_write(UC_ARM_REG_R2, skip_db)
            cnt = [0]
            uc.hook_add(UC_HOOK_BLOCK, lambda u, a, sz, ud: cnt.__setitem__(0, cnt[0] + sz // 4))
            uc.emu_start(syms["run_dec"], sb)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 4)
            return cnt[0], bytes(uc.mem_read(syms["out_y"], 4 * 800 * 480))

        ins_std, y_std = run_one(0)
        ins_fast, y_fast = run_one(1)
        ref_y = b"".join(bytes(f[0]) for f in ref_frames)
        self.assertEqual(y_std, ref_y)
        speedup = ins_std / ins_fast
        mean_diff = sum(abs(a - b) for a, b in zip(y_std, y_fast)) / len(y_std)
        print(f"ARMv5TE 4x800x480: std={ins_std} fast={ins_fast} ratio={speedup:.3f} meanAbsY={mean_diff:.6f}", flush=True)
        self.assertGreaterEqual(speedup, 1.55, f"speedup too low: {speedup:.2f}x")
        self.assertLess(mean_diff, 0.2, f"mean diff too high: {mean_diff:.3f}")


class TestUi684AndPairStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = _build_swap684_elf()

    def test_defaults_and_settings_advanced_and_forget(self):
        defs = self.elf.call("h684_get_defaults")
        self.assertEqual(defs, 0x1f)  # perm=1, aud=1, night=1, async=1, skipDeblock=1
        self.assertEqual(self.elf.call("h684_ui_test_settings_adv"), 0)

    def test_priorities_and_gop_flush(self):
        res = self.elf.call("h684_test_prios_and_gop_flush")
        self.assertEqual(res, 0x0f)  # wp=1, ap=1, p0==253, p1==250

    def test_gestures_triple_tap_wide_swipe_and_hold(self):
        self.elf.call("h684_ui_init_carplay", 1000)
        # 1. Top-right triple-tap within 2000 ms
        for t in (1100, 1400, 1700):
            self.elf.call("h684_ui_msg", 0x201, (40 << 16) | 740, t, 1)
            self.elf.call("h684_ui_msg", 0x202, (40 << 16) | 740, t + 40, 0)
        st = self.elf.call("h684_ui_poll", 1760)
        self.assertEqual(st & 1, 1)          # menuOpen
        self.assertEqual((st >> 8) & 0xff, 1)  # tripleTapMenus
        self.assertEqual(self.elf.call("h684_ui_close_menu"), 0)

        # 2. Wide top swipe (y=55 -> y=130, dx=60, delayed 500 ms -> NO 300 ms cancel!)
        self.elf.call("h684_ui_msg", 0x201, (55 << 16) | 300, 3000, 1)
        self.assertEqual(self.elf.call("h684_ui_poll", 3450) & 1, 0)  # still pending after 450 ms!
        self.elf.call("h684_ui_msg", 0x200, (130 << 16) | 360, 3500, 1)
        st2 = self.elf.call("h684_ui_poll", 3520)
        self.assertEqual(st2 & 1, 1)
        self.assertEqual((st2 >> 16) & 0xff, 1)  # swipeMenus
        self.assertEqual(self.elf.call("h684_ui_close_menu"), 0)

        # 3. Top-right 1.0 s hold
        self.elf.call("h684_ui_msg", 0x201, (40 << 16) | 720, 5000, 1)
        self.assertEqual(self.elf.call("h684_ui_poll", 5900) & 1, 0)
        self.assertEqual(self.elf.call("h684_ui_poll", 6050) & 1, 1)
        self.assertEqual(self.elf.call("h684_ui_close_menu"), 0)

        # 4. Top-right corner downward swipe (x=740, y=20 -> 50 -> 72 -> 90)
        self.elf.call("h684_ui_msg", 0x201, (20 << 16) | 740, 7000, 1)
        self.elf.call("h684_ui_msg", 0x200, (50 << 16) | 740, 7100, 1)
        self.assertEqual(self.elf.call("h684_ui_poll", 7110) & 1, 0)
        self.elf.call("h684_ui_msg", 0x200, (72 << 16) | 740, 7200, 1)
        self.assertEqual(self.elf.call("h684_ui_poll", 7210) & 1, 0)
        self.elf.call("h684_ui_msg", 0x200, (90 << 16) | 740, 7300, 1)
        st4 = self.elf.call("h684_ui_poll", 7320)
        self.assertEqual(st4 & 1, 1)
        self.assertEqual((st4 >> 16) & 0xff, 2)  # swipeMenus incremented to 2
        self.assertEqual(self.elf.call("h684_ui_close_menu"), 0)

    def test_cancel_preparation_without_session(self):
        for how, action in enumerate(("escape", "close", "touch")):
            with self.subTest(action=action):
                self.assertEqual(self.elf.call("h684_test_cancel_preparation", how), 1)

    def test_unplug_auto_exit_to_save_page(self):
        for how in range(4):
            with self.subTest(action=("auto", "retry", "menu_save", "manual_disconnect")[how]):
                self.assertEqual(self.elf.call("h684_test_unplug_exit", how), 1)
                if how != 3:
                    nb = self.elf.read_u32("g_saved_bytes")
                    text = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
                    self.assertEqual(text.count("[END]"), 1)
                    self.assertTrue(text.endswith("[END]\r\n"))
                    self.assertIn("Finish=secondCallback", text)
                    self.assertNotIn("PAIR684", text)

    def test_pair684_store_launch_reload_corrupt_and_forget(self):
        self.assertEqual(self.elf.call("h684_test_pair_store"), 0)

    def test_report_capacity_pair_check_and_negative_matrix(self):
        nb = self.elf.call("h684_emit_report_mode", 1, 0, 0)
        wtext = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
        print(f"CAPACITY: {len(wtext)}/40959 UTF-16 code units", flush=True)
        self.assertGreater(len(wtext), 10000)
        self.assertEqual(wtext.count("[END]"), 1)
        self.assertLessEqual(len(wtext), 40959, f"6.86 worst-case overflow: {len(wtext)}")
        for bad in pair_check.FORBIDDEN:
            self.assertNotIn(bad, wtext)

        for compact in (0, 1):
            for perm in (0, 1):
                nb = self.elf.call("h684_emit_report_mode", 2, compact, perm)
                txt = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
                self.assertEqual(pair_check.assess(txt), report686.VERDICT)
                det = pair_check._assess(txt, details673=True)
                self.assertIn("carplay686 gopDrops=3 fkfTx=2 cmTx=0 audBuf=44100 audOwner=1 pairTry=1 pairOk=1 pairFb=0", det)

        nb = self.elf.call("h684_emit_report_mode", 2, 1, 1)
        valid = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
        lines = valid.lstrip("\ufeff").strip().splitlines()
        self.assertEqual(pair_check.assess("\n".join(l for l in lines if not l.startswith("lwN684GopDrops="))), report686.BAD_CODE)
        self.assertEqual(pair_check.assess("\n".join(l for l in lines if not l.startswith("lwA684Cfg="))), report686.BAD_CODE)
        bad_pair = [l.replace("lwN684PairFallback=0", "lwN684PairFallback=1") if l.startswith("lwN684GopDrops=") else l for l in lines]
        self.assertEqual(pair_check.assess("\n".join(bad_pair)), report686.BAD_CODE)
        bad_wipe = valid.replace("lwA684Cfg=1,1,1,1,0,0,1,1,1", "lwA684Cfg=1,1,1,1,0,2,1,1,1")
        self.assertNotEqual(bad_wipe, valid)
        self.assertEqual(pair_check.assess(bad_wipe), report686.BAD_CODE)
        bad_trig = [l.replace("lwA684Cfg=1,1,1,1,0,0,1,1,1", "lwA684Cfg=1,1,1,1,0,0,2,1,1") if l.startswith("lwA684Cfg=") else l for l in lines]
        self.assertEqual(pair_check.assess("\n".join(bad_trig)), report686.BAD_CODE)

        # Reuse the normalizers on the synthetic ARM report, not archived phone data.
        from unittest.mock import patch
        r682 = report686.report683.report682
        r676 = r682.report681.report676
        with patch.object(r682, "summary", wraps=r682.summary) as m682, \
                patch.object(r676, "summary", wraps=r676.summary) as m680:
            self.assertEqual(pair_check.assess(valid), report686.VERDICT)
        for mock, expect in ((m682, r682.VERDICT), (m680, r676.VERDICT680)):
            raw = "\n".join(mock.call_args.args[0])
            self.assertEqual(pair_check.assess(raw), expect)
            self.assertEqual(pair_check.assess(raw.replace("[END]", "lwN684GopDrops=1\n[END]")), "MIXED_REPORT")

        if os.environ.get("SD686_ARCHIVE_REGRESSION") != "1":
            return
        for field_name, expect in (("QM92.TXT", "SD682_STALL_DIAG_120S"), ("QM93.TXT", "SD680_HWVID_RECOVER_120S")):
            raw = (ROOT / "reports/A4L" / field_name).read_text(encoding="utf-16")
            self.assertEqual(pair_check.assess(raw), expect)
            self.assertEqual(pair_check.assess(raw.replace("[END]", "lwN684GopDrops=1\r\n[END]")), "MIXED_REPORT")


class TestPair46Fastpath684(unittest.TestCase):
    """Real BearSSL TLS 1.2 + pyOpenSSL LockdownServer ARM test for pair46.h 6.86 fast-path & fallback."""

    @classmethod
    @arm_profile()
    def setUpClass(cls):
        from build_pair46 import flags637, inc_flags
        stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="p46ut684_"))
        bear = sorted((ROOT / ".build/bear46").glob("*.o"))
        flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 687))))
        ut_c = stage / "p46ut.c"
        ut_c.write_text(
            '#include "abi.h"\n'
            '#include "live.h"\n'
            # Keep the full Session20 ABI, but stop after a negative StartService.
            '#undef ISYN49\n#undef CSM50\n'
            'extern U GetTickCount(void); extern void Sleep(U);\n'
            'extern void *LocalAlloc(U,U), *LocalFree(void *);\n'
            'typedef struct { U (*bulk)(U,void*,void*,U,U,B*,U); U (*complete)(U);\n'
            '    U (*status)(U,U*,U*); U (*abort)(U,U); U (*release)(U); } LinkHost;\n'
            'typedef Session20 LinkState;\n'
            'extern void *memset(void *, int, size_t);\n'
            'extern void *memcpy(void *, const void *, size_t);\n'
            'extern void *memmove(void *, const void *, size_t);\n'
            'extern int memcmp(const void *, const void *, size_t);\n'
            'extern size_t strlen(const char *);\n'
            'extern U ut_tx(const B *buf, U len);\n'
            'extern U ut_rx(B *buf, U cap);\n'
            'static U be16word(const B *p) { return ((U)p[0]<<24)|((U)p[1]<<16)|((U)p[2]<<8)|p[3]; }\n'
            'static int stopped16(const LinkState *x) { (void)x; return 0; }\n'
            'static U transfer17(const LinkHost *a, U pipe, B *buf, U input, LinkState *x, U *cleanup, U length, U *got) {\n'
            '    (void)a; (void)pipe; (void)x; (void)cleanup;\n'
            '    if (input) { U n = ut_rx(buf, 512u); if (got) *got = n; return 0u; }\n'
            '    U n = ut_tx(buf, length); if (got) *got = n; return (n == length) ? 0u : 12u;\n'
            '}\n'
            '#include "words44.h"\n'
            '#include "pair46.h"\n'
            'static Session20 g_s;\n'
            'static Pair46Pre g_saved_pre;\n'
            'static Pair684Out g_saved_out;\n'
            'static B g_txrx[1024];\n'
            'void ut_reset_session(void) { memset(&g_s, 0, sizeof(g_s)); memset(g_txrx, 0, sizeof(g_txrx)); }\n'
            'Pair46Pre *ut_pre_ptr(void) { return &g_s.pairPre; }\n'
            'void ut_save_pre(void) { g_saved_pre = g_s.pairPre; }\n'
            'void ut_save_out(void) { g_saved_out = g_s.pairOut684; }\n'
            'void ut_load_cached_pre(const B seed64[64]) {\n'
            '    g_s.pairPre = g_saved_pre;\n'
            '    memcpy(g_s.pairPre.tlsSeed, seed64, 64u);\n'
            '    g_s.pairPre.pair684Cached = 1u;\n'
            '    g_s.pairPre.devPubFmt684 = g_saved_out.devPubFmt;\n'
            '    g_s.pairPre.devPubDerLen684 = g_saved_out.devPubDerLen;\n'
            '    g_s.pairPre.devDerLen684 = g_saved_out.devDerLen;\n'
            '    memcpy(g_s.pairPre.devPubDer684, g_saved_out.devPubDer, g_saved_out.devPubDerLen);\n'
            '    g_s.pairPre.ready = 1u;\n'
            '}\n'
            'U ut_run(void) {\n'
            '    LinkHost h = {0}; U cleanup = 0u;\n'
            '    return pair46(&h, 1u, 2u, g_txrx, &g_s, &cleanup);\n'
            '}\n'
            'U ut_stat(U which) {\n'
            '    switch (which) {\n'
            '        case 0: return g_s.pair.result;\n'
            '        case 1: return g_s.pair.stage;\n'
            '        case 2: return g_s.pair.peerKeyMatch;\n'
            '        case 3: return g_s.pair.encQueryOk;\n'
            '        case 4: return g_s.pair.stopSessOk;\n'
            '        case 5: return g_s.pair.tlsClosed;\n'
            '        case 6: return g_s.pair.dllWiped;\n'
            '        case 7: case 8: case 9: pair684_stats(&g_s);\n'
            '            return g_s.timing640.net684[N684_PairFastTry + which - 7];\n'
            '        case 10: return g_s.pairOut684.ready;\n'
            '        case 11: return g_s.pairOutSet684;\n'
            '        default: return 0xffffffffu;\n'
            '    }\n'
            '}\n'
            'int entry(void *h, U r, void *p) { (void)h; (void)r; (void)p; return 1; }\n',
            encoding="ascii",
        )
        saved = build.work
        try:
            build.work = stage
            build.build(
                "PAIR46UT684", *flags, *inc_flags, "-Wno-unused-function", "-I", str(ROOT / "driver/iphone"),
                folder=stage, src=str(ut_c),
                exports=("ut_reset_session", "ut_pre_ptr", "ut_save_pre", "ut_save_out", "ut_load_cached_pre", "ut_run", "ut_stat"),
                objects=bear, writable=True,
            )
        finally:
            build.work = saved
        cls.dll_path = stage / "PAIR46UT684.DLL"

        # Generate one real 2048-bit RSA root key + root/host X.509 certs once for all 3 runs.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime, timedelta, timezone

        root_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        host_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rn = root_sk.private_numbers()
        pub_n = rn.public_numbers.n.to_bytes(256, "big")
        pub_e = rn.public_numbers.e.to_bytes(3, "big")

        def _i2b(v):
            ln = (v.bit_length() + 7) // 8
            return v.to_bytes(ln, "big")

        p_b, q_b, dp_b, dq_b, iq_b = _i2b(rn.p), _i2b(rn.q), _i2b(rn.dmp1), _i2b(rn.dmq1), _i2b(rn.iqmp)
        now = datetime(2025, 1, 1, tzinfo=timezone.utc)
        empty = x509.Name([])
        root_cert = (
            x509.CertificateBuilder()
            .subject_name(empty).issuer_name(empty)
            .public_key(root_sk.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=365))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(root_sk, hashes.SHA256())
        )
        host_cert = (
            x509.CertificateBuilder()
            .subject_name(empty).issuer_name(empty)
            .public_key(host_sk.public_key())
            .serial_number(2)
            .not_valid_before(now - timedelta(days=365))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(root_sk, hashes.SHA256())
        )
        root_der = root_cert.public_bytes(serialization.Encoding.DER)
        host_der = host_cert.public_bytes(serialization.Encoding.DER)
        assert len(root_der) <= 1024 and len(host_der) <= 1024
        priv_blob = (p_b + q_b + dp_b + dq_b + iq_b).ljust(640, b"\x00")
        pub_blob = (pub_n + pub_e).ljust(260, b"\x00")
        cls.pre_blob = (
            struct.pack(
                "<15I",
                1, 2048, 0, 0, 0, 0,
                len(root_der), len(host_der),
                len(p_b), len(q_b), len(dp_b), len(dq_b), len(iq_b),
                len(pub_n), len(pub_e),
            )
            + priv_blob + pub_blob
            + root_der.ljust(1024, b"\x00")
            + host_der.ljust(1024, b"\x00")
            + b"11111111-2222-4333-8444-555555555555".ljust(40, b"\x00")
            + b"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE".ljust(40, b"\x00")
            + bytes((i * 7 + 3) & 0xff for i in range(64))
        )

    def _make_runner(self, server):
        import pefile
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

        base = 0x10000000
        pe = pefile.PE(str(self.dll_path))
        if base != pe.OPTIONAL_HEADER.ImageBase:
            pe.relocate_image(base)
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base, pe.get_memory_mapped_image())
        u.mem_map(0x00800000, 0x00100000)  # API stubs + stack
        u.mem_map(0x02000000, 0x00200000)  # LocalAlloc heap
        heap_off = [0]
        now_ms = [1000]
        exports = {s.name.decode(): base + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        apis = {}
        for i, item in enumerate(pe.DIRECTORY_ENTRY_IMPORT[0].imports):
            stub = 0x00800100 + 4 * i
            apis[stub] = item.name.decode()
            u.mem_write(item.address, struct.pack("<I", stub))

        def hook(uc, pc, sz, ud):
            name = apis[pc]
            a = uc.reg_read(UC_ARM_REG_R0)
            b = uc.reg_read(UC_ARM_REG_R1)
            c = uc.reg_read(UC_ARM_REG_R2)
            ret = 0
            if name == "memset":
                uc.mem_write(a, bytes([b & 0xff]) * c)
                ret = a
            elif name == "memcpy" or name == "memmove":
                uc.mem_write(a, bytes(uc.mem_read(b, c)))
                ret = a
            elif name == "memcmp":
                ret = int(uc.mem_read(a, c) != uc.mem_read(b, c))
            elif name == "strlen":
                ln = 0
                while uc.mem_read(a + ln, 1)[0] != 0:
                    ln += 1
                ret = ln
            elif name == "GetTickCount":
                now_ms[0] += 1
                ret = now_ms[0]
            elif name == "Sleep":
                now_ms[0] += a
                ret = 0
            elif name == "LocalAlloc":
                sz_al = max(16, (b + 15) & ~15)
                addr = 0x02000000 + heap_off[0]
                heap_off[0] += sz_al
                assert heap_off[0] <= 0x00200000
                uc.mem_write(addr, b"\x00" * sz_al)
                ret = addr
            elif name == "LocalFree":
                ret = 0
            elif name == "ut_tx":
                pkt = bytes(uc.mem_read(a, b))
                server.on_usb_out(pkt)
                ret = b
            elif name == "ut_rx":
                if server.out_frames:
                    chunk = server.out_frames.pop(0)
                    assert len(chunk) <= b
                    uc.mem_write(a, chunk)
                    ret = len(chunk)
                else:
                    ret = 0
            else:
                raise AssertionError(f"unexpected import {name}")
            uc.reg_write(UC_ARM_REG_R0, ret)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        u.hook_add(UC_HOOK_CODE, hook, begin=0x00800100, end=0x00800400)

        def call(fn, *args):
            for idx, val in enumerate(args):
                u.reg_write(UC_ARM_REG_R0 + idx, val)
            u.reg_write(UC_ARM_REG_SP, 0x008ff000)
            u.reg_write(UC_ARM_REG_LR, 0x00800ff0)
            u.emu_start(exports[fn], 0x00800ff0)
            return u.reg_read(UC_ARM_REG_R0)

        return u, call

    def test_fresh_cached_fastpath_and_invalid_host_fallback(self):
        import test_pair46

        old_kit, old_ktls, old_isyn = test_pair46.KIT, test_pair46.KTLS, test_pair46.ISYN
        test_pair46.KIT, test_pair46.KTLS, test_pair46.ISYN = True, False, False
        try:
            class UtLockdown(test_pair46.LockdownServer):
                def _handle_plist(self, msg):
                    if msg.get("Request") == "StartSession" and self.case == "device_locked":
                        self._emit_plist({"Request": "StartSession", "Error": "PasswordProtected"})
                        return
                    if msg.get("Request") == "StartSession" and self.paired_record is None:
                        self._emit_plist({"Request": "StartSession", "Error": "InvalidHostID"})
                        return
                    return super()._handle_plist(msg)

            def reconnect(srv):
                # New transport and TLS state, same simulated phone and trust store.
                self.assertTrue(srv.server_closed)
                self.assertFalse(srv.tcp_open)
                # The mock can have a final FIN+ACK queued after close_notify.
                self.assertTrue(all(len(f) == 36 and f[29] == 0x11 for f in srv.out_frames))
                srv.out_frames.clear()
                srv.pair_attempts = 0
                srv.setup_seen = srv.buid_set = srv.server_closed = False
                srv.rx_buf.clear()
                srv.ssl = srv.first_random = None
                srv.tls_handshook = srv.query_seen = srv.stop_seen = srv.kit_seen = False

            srv = UtLockdown("kit_invalid")
            u, call = self._make_runner(srv)

            # Run 1: fresh pairing
            call("ut_reset_session")
            pre_ptr = call("ut_pre_ptr")
            u.mem_write(pre_ptr, self.pre_blob)
            call("ut_save_pre")
            rc1 = call("ut_run")
            self.assertEqual(rc1, 1, ("stage", call("ut_stat", 1)))
            self.assertEqual(srv.pair_attempts, 1)
            self.assertIsNotNone(srv.paired_record)
            self.assertEqual([call("ut_stat", i) for i in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)],
                             [1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1])
            call("ut_save_out")

            # Run 2: cached fast-path skips Stage 2-3 completely (pair_attempts == 0)
            reconnect(srv)
            call("ut_reset_session")
            seed2 = bytes((i * 11 + 5) & 0xff for i in range(64))
            sp2 = 0x021f0000
            u.mem_write(sp2, seed2)
            call("ut_load_cached_pre", sp2)
            rc2 = call("ut_run")
            self.assertEqual(rc2, 1, ("stage", call("ut_stat", 1)))
            self.assertEqual(srv.pair_attempts, 0)
            self.assertEqual([call("ut_stat", i) for i in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)],
                             [1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0])

            # Run 3: server forgot pairing record -> InvalidHostID -> seamless fallback to Stage 2-3 re-pair
            srv.paired_record = None
            reconnect(srv)
            call("ut_reset_session")
            seed3 = bytes((i * 17 + 9) & 0xff for i in range(64))
            u.mem_write(sp2, seed3)
            call("ut_load_cached_pre", sp2)
            rc3 = call("ut_run")
            self.assertEqual(rc3, 1, ("stage", call("ut_stat", 1)))
            self.assertEqual(srv.pair_attempts, 1)
            self.assertIsNotNone(srv.paired_record)
            self.assertEqual([call("ut_stat", i) for i in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)],
                             [1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1])

            # A locked phone or a missing SSL flag is NOT evidence of revoked trust.
            reconnect(srv)
            for case, rc in (("device_locked", 10), ("no_ssl", 11)):
                with self.subTest(case=case):
                    srv.case = case
                    call("ut_reset_session")
                    u.mem_write(sp2, os.urandom(64))
                    call("ut_load_cached_pre", sp2)
                    self.assertEqual(call("ut_run"), rc)
                    self.assertEqual(srv.pair_attempts, 0)
                    self.assertEqual([call("ut_stat", i) for i in (6, 7, 8, 9, 10, 11)], [1, 1, 0, 0, 0, 0])
        finally:
            test_pair46.KIT, test_pair46.KTLS, test_pair46.ISYN = old_kit, old_ktls, old_isyn


class TestStagedBinary684(unittest.TestCase):
    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD686_QA_STAGE")
        if not stage:
            self.skipTest("SD686_QA_STAGE not set")
        exe_h, helper_h = build_sd686.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(helper_h), 64)


if __name__ == "__main__":
    unittest.main()
