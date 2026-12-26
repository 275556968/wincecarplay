"""Comprehensive offline ARMv4T Unicorn verification suite for CEProbe 6.83 SD.

Covers all 8 approved features:
1. Fullscreen CVR_SetDstRect (0,0,1,1) regression guard mirroring real BHVidRenderer.dll
   (strictly rejects 0.9f / 0x3f666666 with rc=2 INVALID_PARAM).
2. Configurable USB Bulk IN read chunk (8KB / 16KB / 32KB) + silent zero-payload
   NZ_OTHER tail classifier (raw NCMH / NDP / IPv6 eth counts, first offset, zero bytes).
3. 1:1 fullscreen (0..799, 0..479) touch + top-edge swipe-down + top-right 1.5 s long-press
   + Quick Menu overlay pause/resume with instant cached frame re-present.
4. Async edge264 worker step + double-buffered I420 staging + smart IDR catch-up.
5. Permanent mode (no 145 s timeout) vs 120 s diagnostic mode + Settings toggles +
   cleanupCode=0 fix (preserving real error codes).
6. Wired CarPlay audio: multi-stream SETUP #2 (110+100+101) bplist round-trip verified
   by Python plistlib.loads(), ChaCha20-Poly1305 RTP UDP audio decrypt + BE16->LE16 swap,
   audio-only TEARDOWN keeping P670_TeardownSeen==0, 24kHz mono->44.1kHz stereo resampler +
   25% media ducking, and setNightMode HAP-encrypted event command.
7. Report capacity (<= 40,959 UTF-16 code units, single [END], zero FORBIDDEN),
   plain/compact permanent & 120 s pair_check validation, negative/mixed matrix,
   and staged binary verification when SD683_QA_STAGE is set.
"""
import hashlib
import hmac
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import build
import build_sd683
from build_sd665 import arm_profile
from test_sd680 import (
    HOST,
    Model680,
    RING_ADDR,
    TcpConn,
    DUT_IP,
    PEER_IP,
    _make_high_l31_sample,
    ipv6_checksum,
    make_eth_ipv6,
    make_tcp_eth,
    ncm_block,
)
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report683  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers: IPv6 UDP frame builder + HKDF-SHA512 + HAP frame decrypt
# ---------------------------------------------------------------------------
def make_udp_eth(sport, dport, payload):
    length = 8 + len(payload)
    hdr = bytearray(struct.pack("!HHHH", sport, dport, length, 0))
    pkt = hdr + payload
    ck = ipv6_checksum(PEER_IP, DUT_IP, 17, pkt)
    struct.pack_into("!H", pkt, 6, ck if ck != 0 else 0xffff)
    return make_eth_ipv6(17, bytes(pkt))


def hkdf_sha512_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


def seal_rtp_audio(key: bytes, seq: int, ts: int, be_lpcm: bytes, nonce8: bytes) -> bytes:
    rtp_hdr = struct.pack("!BBHII", 0x80, 96, seq & 0xffff, ts & 0xffffffff, 0x12345678)
    nonce12 = b"\x00\x00\x00\x00" + nonce8
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce12, be_lpcm, rtp_hdr[4:12])
    return rtp_hdr + ct_tag + nonce8


def hap_seal_frames(key: bytes, nonce_start: int, plain: bytes):
    out = bytearray()
    pos = 0
    nonce = nonce_start
    while pos < len(plain):
        chunk = plain[pos:pos + 1024]
        aad = struct.pack("<H", len(chunk))
        n12 = b"\x00\x00\x00\x00" + struct.pack("<Q", nonce)
        ct = ChaCha20Poly1305(key).encrypt(n12, chunk, aad)
        out += aad + ct
        pos += len(chunk)
        nonce += 1
    return bytes(out), nonce


def hap_open_frames(key: bytes, nonce_start: int, wire: bytes):
    out = bytearray()
    pos = 0
    nonce = nonce_start
    while pos < len(wire):
        blen = struct.unpack_from("<H", wire, pos)[0]
        aad = wire[pos:pos + 2]
        ct = wire[pos + 2:pos + 2 + blen + 16]
        n12 = b"\x00\x00\x00\x00" + struct.pack("<Q", nonce)
        out += ChaCha20Poly1305(key).decrypt(n12, ct, aad)
        pos += 2 + blen + 16
        nonce += 1
    return bytes(out), nonce


def extract_rtsp_reply(raw: bytes):
    idx = raw.find(b"\r\n\r\n")
    assert idx > 0, f"no RTSP header end in {raw!r}"
    return raw[:idx].decode("ascii"), raw[idx + 4:]


# ---------------------------------------------------------------------------
# Build real ARMv4T NET683SIM.DLL (port.c + pair649.c + lwIP + BearSSL)
# ---------------------------------------------------------------------------
@arm_profile()
def _build_net683_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net683sim_"))
    objects, lwflags = build_sd683.network_objects(stage)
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
        '#include "net633/net683_fields.h"\n'
        '#include "net633/vid680_ring.h"\n'
        '#include "net633/aud683_ring.h"\n'
        '#include <stdint.h>\n'
        '#include <string.h>\n'
        'void *memcpy(void *, const void *, unsigned);\n'
        'void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n'
        'extern void aud683_set_ring(void *);\n'
        'extern int aud683_on_setup(unsigned, unsigned, unsigned, unsigned, const uint8_t *);\n'
        'extern void aud683_on_teardown(unsigned);\n'
        'extern size_t pair649_on_data(const uint8_t *, size_t, uint8_t *, size_t);\n'
        'extern void pair649_test_set_hap_keys(const uint8_t *, const uint8_t *, const uint8_t *);\n'
        '/* Expose raw pair649 helpers for deterministic SETUP #2 + TEARDOWN tests. */\n'
        'unsigned sim683_get_base(unsigned which) {\n'
        '  switch (which) {\n'
        '    case 0: return FIRST652_BASE;\n'
        '    case 1: return POSTM4_670_BASE;\n'
        '    case 2: return SCREEN676_BASE;\n'
        '    case 3: return CMD678_BASE;\n'
        '    case 4: return NET680_BASE;\n'
        '    case 5: return sizeof(VidRing680);\n'
        '    case 6: return NET682_BASE;\n'
        '    case 7: return NET683_BASE;\n'
        '    case 8: return sizeof(AudRing683);\n'
        '    case 9: return (unsigned)offsetof(VidRing680, cfg683);\n'
        '    case 10: return (unsigned)offsetof(AudRing683, media);\n'
        '    case 11: return (unsigned)offsetof(AudRing683, prompt);\n'
        '    default: return 0xffffffffu;\n'
        '  }\n'
        '}\n'
        'unsigned get_base680(unsigned which) { return sim683_get_base(which); }\n'
        'unsigned sim683_aud_setup(unsigned type, unsigned is_media, unsigned rate, unsigned ch, const uint8_t *key) {\n'
        '  return (unsigned)aud683_on_setup(type, is_media, rate, ch, key);\n'
        '}\n'
        'void sim683_aud_teardown(unsigned type) { aud683_on_teardown(type); }\n'
        'unsigned sim683_bplist_roundtrip(const uint8_t *req, unsigned rlen, uint8_t *out, unsigned cap) {\n'
        '  (void)req; (void)rlen; (void)out; (void)cap; return 0;\n'
        '}\n'
        'int entry(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }\n',
        encoding="ascii",
    )
    # Also add a tiny direct wrapper calling setup683_parse_streams + encode_reply + cmd683_seal_night_mode
    bplist_test_c = stage / "bp683_ut.c"
    bplist_test_c.write_text(
        '#include "setup683_bplist.h"\n'
        '#include "cmd678.h"\n'
        'unsigned ut_setup_roundtrip(const uint8_t *req, unsigned rlen, uint8_t *out, unsigned cap) {\n'
        '  Setup683Req sr; Setup683RespItem items[SETUP683_MAX_STREAMS]; unsigned n=0;\n'
        '  if (!setup683_parse_streams(req, rlen, &sr)) return 0;\n'
        '  for (unsigned i=0; i<sr.count; i++) {\n'
        '    const Setup683ReqItem *it = &sr.items[i];\n'
        '    if (it->type == 110u) { items[n].type=110; items[n].data_port=7003; items[n].ctrl_port=0; items[n].conn_id=0; n++; }\n'
        '    else if (it->type == 100u || it->type == 101u) {\n'
        '      uint32_t rate=0, ch=0;\n'
        '      if (aud683_parse_lpcm_format(it->audio_format, &rate, &ch)) {\n'
        '        items[n].type=it->type; items[n].data_port=(it->type==100)?7004:7006;\n'
        '        items[n].ctrl_port=(it->type==100)?7005:7007; items[n].conn_id=it->conn_id; n++;\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '  return (unsigned)setup683_encode_reply(items, n, out, cap);\n'
        '}\n'
        'unsigned ut_parse_teardown(const uint8_t *req, unsigned rlen) {\n'
        '  uint32_t a=0, s=0, m=0, p=0;\n'
        '  setup683_parse_teardown(req, rlen, &a, &s, &m, &p);\n'
        '  return (a<<0)|(s<<1)|(m<<2)|(p<<3);\n'
        '}\n'
        'unsigned ut_seal_night(const uint8_t *ev_key, int night, uint8_t *wire, unsigned cap) {\n'
        '  Cmd678 c; cmd678_reset(&c); cmd678_set_ev_key(&c, ev_key);\n'
        '  return (unsigned)cmd683_seal_night_mode(&c, night, wire, cap);\n'
        '}\n',
        encoding="ascii",
    )
    bp_o = out / "bp683_ut.o"
    build.compile_arm(bplist_test_c, bp_o, *lwflags)
    objects.append(bp_o)

    exports = (
        "boot", "pump633", "stats633",
        "pair651_set_mfi", "pair651_clear_mfi",
        "pair680_set_seed", "port680_should_recover", "port680_reset_ctrl",
        "port680_note_recover_start", "port680_busy",
        "vid680_set_ring", "aud683_set_ring",
        "get_base680", "sim683_get_base", "sim683_aud_setup", "sim683_aud_teardown",
        "ut_setup_roundtrip", "ut_parse_teardown", "ut_seal_night",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET683SIM", *build_sd683.NETFLAGS, "-I", str(ROOT), "-I", str(ROOT / "net633"),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET683SIM.DLL"


_N683_NAMES = (
    "UsbReadSz", "TailRawNcmh", "TailRawNdp", "TailRawV6Eth", "TailFirstOff", "TailZeroBytes",
    "AudSetup100", "AudSetup101", "AudTeardown",
    "AudRxPkts", "AudDecOk", "AudDecFail", "AudDropFull", "AudCtrlPkts",
    "AudLastRate", "AudLastCh", "NightModeTx", "ModeFlags",
)


def _read_n683(m: Model680):
    base = m.call("sim683_get_base", 7) & 0xffffffff
    return {k: m.stat(base + i) & 0xffffffff for i, k in enumerate(_N683_NAMES)}


# ---------------------------------------------------------------------------
# Build real ARMv4T swap683.elf (verbatim probe/swap.c + screen12.h + ui683.h +
# vid683_async.h + aud683_wave.h + real edge264)
# ---------------------------------------------------------------------------
EXTRA_683_HARNESS_C = r'''
extern unsigned g_reg_present;
extern unsigned g_reg_del_rc;
extern const unsigned char *g_stamp_ptr;
extern unsigned g_stamp_len;
extern const C *g_dll_ptr;
extern unsigned g_dll_len;

/* Strict BHVidRenderer.dll CVR_SetDstRect mock mirroring real 0x101600-0x1016fc!
   Returns 0 ONLY for (0.0, 0.0, 1.0, 1.0); returns 2 (INVALID_PARAM) for 0.9f or any other rect. */
static unsigned g_cvr_create_cnt, g_cvr_delete_cnt, g_cvr_last_r, g_cvr_last_b, g_cvr_reject_cnt;
static int mock683_cvr_create(void **out, U h) {
    (void)h;
    g_cvr_create_cnt++;
    static unsigned dummy_vr = 0x55AA0001u;
    if (out) *out = &dummy_vr;
    return 0;
}
static void mock683_cvr_delete(void *vr) { (void)vr; g_cvr_delete_cnt++; }
static int mock683_cvr_setdst(void *vr, U l, U t, U r, U b) {
    (void)vr;
    g_cvr_last_r = r;
    g_cvr_last_b = b;
    if (l == 0u && t == 0u && r == 0x3F800000u && b == 0x3F800000u) return 0;
    g_cvr_reject_cnt++;
    return 2; /* REAL BHVidRenderer.dll INVALID_PARAM */
}

static int mock683_cvr_setfmt(void *vr, U fmt, U w, U h, const Rect680 *src, U *ioY, U *ioUV) {
    (void)vr; (void)fmt; (void)w; (void)h; (void)src; (void)ioY; (void)ioUV; return 0;
}
static int mock683_cvr_setdisp(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
static int mock683_cvr_setlayer(void *vr, U a, U b, U c) { (void)vr; (void)a; (void)b; (void)c; return 0; }
static int mock683_cvr_wait(void *vr) { (void)vr; return 0; }
static B g_mock_surf_mem[800 * 480 * 2];
static U g_mock_surf_desc[4];
static int mock683_cvr_create_surf(void *vr, void **out, U cnt) {
    (void)vr; (void)cnt;
    g_mock_surf_desc[0] = 0u;
    g_mock_surf_desc[1] = (U)(uintptr_t)g_mock_surf_mem;
    if (out) *out = g_mock_surf_desc;
    return 0;
}
static int mock683_cvr_destroy_surf(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int mock683_cvr_lock_surf(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int mock683_cvr_unlock_surf(void *vr, void *s) { (void)vr; (void)s; return 0; }
static int mock683_cvr_render(void *vr, void *s, U f) { (void)vr; (void)s; (void)f; return 0; }

static AudRing683 g_aud_ring_storage;

unsigned h683_setup_strict_cvr(void) {
    g_cvr_create_cnt = g_cvr_delete_cnt = g_cvr_last_r = g_cvr_last_b = g_cvr_reject_cnt = 0u;
    memset(&vid680, 0, sizeof(vid680));
    vid680.ring = &g_ring_storage;
    memset(vid680.ring, 0, sizeof(VidRing680));
    vid680.ring->magic = VID680_MAGIC;
    vid680.ring->input681.magic = T681_MAGIC;
    vid680.ring->input681.origin = 1000u;
    vid680.ring->input681.epoch = 1u;
    vid680.ring->input681.ready = 1u;
    vid680.cvrCreate = mock683_cvr_create;
    vid680.cvrDelete = mock683_cvr_delete;
    vid680.cvrSetFmt = mock683_cvr_setfmt;
    vid680.cvrSetDisp = mock683_cvr_setdisp;
    vid680.cvrSetDst = mock683_cvr_setdst;
    vid680.cvrSetLayer = mock683_cvr_setlayer;
    vid680.cvrWait = mock683_cvr_wait;
    vid680.cvrCreateSurf = mock683_cvr_create_surf;
    vid680.cvrDestroySurf = mock683_cvr_destroy_surf;
    vid680.cvrLockSurf = mock683_cvr_lock_surf;
    vid680.cvrUnlockSurf = mock683_cvr_unlock_surf;
    vid680.cvrRender = mock683_cvr_render;
    vid680.hVR = 0x1001u;
    void *vr = 0;
    mock683_cvr_create(&vr, g_mock_win_h);
    vid680.vr = vr;
    vid680.vrOk = 1u;
    vid680.fbMode = 1u;
    vid680.hwOk = 1u;
    vid680.hwInit = 1u;
    vid680.flags = V680_F_RING_OK | V680_F_HW_INIT_OK | V680_F_FB_MODE | V680_F_SW_MODE;
    g_ring_ptr = vid680.ring;
    return (unsigned)(uintptr_t)vid680.ring;
}
unsigned h683_test_setdst_09f(void) {
    return (unsigned)mock683_cvr_setdst(vid680.vr, 0u, 0u, 0x3f666666u, 0x3f666666u);
}
unsigned h683_test_setup_vr(unsigned w, unsigned h) {
    return (unsigned)vid680_setup_vr(w, h);
}
unsigned h683_get_cvr_stats(unsigned which) {
    if (which == 0) return g_cvr_create_cnt;
    if (which == 1) return g_cvr_delete_cnt;
    if (which == 2) return g_cvr_last_r;
    if (which == 3) return g_cvr_last_b;
    if (which == 4) return g_cvr_reject_cnt;
    if (which == 5) return vid680.renOk;
    if (which == 6) return vid680.initErr;
    if (which == 7) return vid680.ring->cfg683.asyncDecOk;
    if (which == 8) return vid680.ring->cfg683.asyncDrops;
    if (which == 9) return vid680.ring->cfg683.menuOpens;
    if (which == 10) return vid680.ring->cfg683.menuResumes;
    if (which == 11) return ui681.menuOpen;
    if (which == 12) return ui681.page;
    return 0xffffffffu;
}
unsigned h683_async_push_and_run(const unsigned char *annexb, unsigned len, unsigned is_idr, unsigned sps_gen) {
    VidRing680 *r = vid680.ring;
    if (sps_gen) r->sps_gen = sps_gen;
    unsigned wr = r->wr_seq;
    VidSlot680 *sl = &r->slot[wr & (VID680_SLOTS - 1u)];
    memcpy(sl->data, annexb, len);
    sl->len = len;
    sl->flags = is_idr ? VID680_SLOT_IDR : 0u;
    r->input681.at[wr & (VID680_SLOTS - 1u)] = 10u;
    r->input681.scene[wr & (VID680_SLOTS - 1u)] = 1u;
    r->input681.post[wr & (VID680_SLOTS - 1u)] = 0u;
    r->wr_seq = wr + 1u;
    r->pushed++;
    return 1u;
}
unsigned h683_async_step_and_poll(void) {
    int s = vid683_worker_step();
    vid683_poll(g_mock_win_h, ui681.menuOpen ? 1 : 0);
    return (unsigned)s;
}
unsigned h683_async_reset(void) {
    vid683_async_stop();
    memset(&async683, 0, sizeof(async683));
    return 1u;
}
unsigned h683_touch_init(unsigned tick) {
    g_tick = tick;
    started = 1000u;
    phase = WAIT_PHONE;
    playing = 1u;
    ui681_start(g_mock_win_h);
    ui681.active = 1u;
    ui681.page = PAGE683_CARPLAY;
    ui681.focused = 1u;
    ui681.menuOpen = 0u;
    vid681Scene = 1u;
    vid681Config = 1u;
    vid680.flags |= V680_F_RENDERED;
    vid680.tornDown = 0u;
    vid680.hdrOk = 1u;
    return 1u;
}
unsigned h683_ui_msg(unsigned msg, unsigned xy, unsigned tick, unsigned w) {
    g_tick = tick;
    ui681.msgTick = tick;
    ui681.msgValid = (msg >= 0x200u && msg <= 0x202u) ? 1u : 0u;
    int r = ui681_input(g_mock_win_h, msg, w, xy);
    ui681.msgValid = 0u;
    return (unsigned)r;
}
unsigned h683_ui_poll(unsigned tick) {
    g_tick = tick;
    ui681_poll(g_mock_win_h);
    return ui681.menuOpen;
}
unsigned h683_take_touch(unsigned *out_kind, unsigned *out_x, unsigned *out_y) {
    unsigned gen = 0, tick = 0;
    unsigned cmd = t681_take(&vid680.ring->input681, &gen, &tick);
    if (!cmd) return 0u;
    if (out_kind) *out_kind = t681_kind(cmd);
    if (out_x) *out_x = t681_x(cmd);
    if (out_y) *out_y = t681_y(cmd);
    return cmd;
}
typedef struct {
    unsigned m_rate, m_ch, m_frames, p_rate, p_ch, p_frames, max_out;
    const short *m_pcm;
    const short *p_pcm;
    short *out_stereo;
} MixTest683;
unsigned h683_test_mix(const MixTest683 *t) {
    memset(&aud683, 0, sizeof(aud683));
    memset(&g_aud_ring_storage, 0, sizeof(g_aud_ring_storage));
    g_aud_ring_storage.magic = AUD683_MAGIC;
    g_aud_ring_storage.audio_enabled = 1u;
    aud683.ring = &g_aud_ring_storage;
    if (t->m_frames) aud683_push(&g_aud_ring_storage, AUD683_MEDIA, (const uint8_t *)t->m_pcm, t->m_frames * t->m_ch * 2u, t->m_rate, t->m_ch);
    if (t->p_frames) aud683_push(&g_aud_ring_storage, AUD683_PROMPT, (const uint8_t *)t->p_pcm, t->p_frames * t->p_ch * 2u, t->p_rate, t->p_ch);
    U ducks = 0u;
    U got = aud683_mix_block(t->out_stereo, t->max_out, &ducks);
    return (ducks << 16) | (got & 0xffffu);
}
extern unsigned g683_heap_live(void);
unsigned h683_heap_live(void) { return g683_heap_live(); }
unsigned h683_test_permanent_mode(unsigned perm_mode, unsigned elapsed_ms) {
    memset(&g_sess, 0, sizeof(g_sess));
    snap = (Snapshot *)&g_sess;
    Session20 *x = session20();
    x->first.gate = DONE12;
    x->first.step = 1u;
    x->after.step = 25u;
    x->attempted = 1u;
    settings683.permanentMode = perm_mode;
    started = 1000u;
    waiting20 = 1u;
    wait20 = 2000u;
    secondSeen23 = 1u;
    secondAt23 = 3000u;
    stopping23 = 0u;
    stopCause23 = 0;
    g_tick = 3000u + elapsed_ms;
    playing = 1u;
    tick20(g_mock_win_h, 0);
    return stopping23;
}
unsigned h683_test_cleanup(unsigned del_rc) {
    g_reg_present = 1u;
    g_reg_del_rc = del_rc;
    g_stamp_ptr = (const unsigned char *)stamp12;
    g_stamp_len = sizeof(stamp12);
    g_dll_ptr = DLL12;
    g_dll_len = sizeof(DLL12);
    g_saved_bytes = 0u;
    len = 0u;
    g_tick = 50000u;
    core = GetModuleHandleW(L"coredll.dll");
    (void)reg12();
    memset(&g_sess, 0, sizeof(g_sess));
    snap = (Snapshot *)&g_sess;
    owned12 = 1u; clean = 0u; regcode = 0u; dllGone = 0u;
    phase = RETURN_DISK; playing = 0u; hasReport683 = 0u;
    restore();
    save_report683(g_mock_win_h);
    return g_saved_bytes;
}
unsigned h683_get_clean(void) { return clean; }
unsigned h683_get_regcode(void) { return regcode; }
unsigned h683_get_remaining(void) { return remaining; }
unsigned h683_test_prestart_home_settings(void) {
    /* Exercise Home -> Settings -> all 5 toggles -> Home BEFORE ui681_start() is ever called. */
    memset(&ui681, 0, sizeof(ui681));
    phase = REMOVE;
    playing = 0u;
    settings683.permanentMode = 1u;
    settings683.audioEnabled = 1u;
    settings683.usbReadSize = 16384u;
    settings683.nightMode = 0u;
    settings683.asyncDecode = 1u;
    ui681_input(g_mock_win_h, 0x201u, 1u, (120u << 16) | 600u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (120u << 16) | 600u);
    if (ui681.h != g_mock_win_h || ui681.page != PAGE683_SETTINGS || !ui681.painted) return 10u;
    /* Toggle mode, audio, usbReadSize, nightMode, asyncDecode */
    ui681_input(g_mock_win_h, 0x201u, 1u, (140u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (140u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x201u, 1u, (140u << 16) | 580u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (140u << 16) | 580u);
    ui681_input(g_mock_win_h, 0x201u, 1u, (260u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (260u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x201u, 1u, (260u << 16) | 580u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (260u << 16) | 580u);
    ui681_input(g_mock_win_h, 0x201u, 1u, (380u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (380u << 16) | 200u);
    if (settings683.permanentMode != 0u) return 11u;
    if (settings683.audioEnabled != 0u) return 12u;
    if (settings683.usbReadSize != 8192u) return 13u;
    if (settings683.nightMode != 1u) return 14u;
    if (settings683.asyncDecode != 0u) return 15u;
    /* Return Home */
    ui681_input(g_mock_win_h, 0x201u, 1u, (40u << 16) | 680u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (40u << 16) | 680u);
    if (ui681.page != PAGE683_HOME) return 16u;
    settings683.permanentMode = 1u;
    settings683.audioEnabled = 1u;
    settings683.usbReadSize = 16384u;
    settings683.nightMode = 0u;
    settings683.asyncDecode = 1u;
    return 0u;
}
unsigned h683_emit_report_mode(unsigned mode, unsigned force_compact, unsigned perm_mode) {
    /* mode 1: worst-case full load; mode 2: valid coherent 6.83 report */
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
        cfgResult683.menuOpens = cfgResult683.menuResumes = cfgResult683.asyncDecOk = cfgResult683.asyncDrops = 0xffffffffu;
        cfgResult683.waveOpenOk = 1u; cfgResult683.waveOpenErr = cfgResult683.waveBufsOut = cfgResult683.waveUnderruns = cfgResult683.audDuckEvents = 0xffffffffu;
        put(0xfeff);
        add(L"CEProbe 6.83 / 05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD\r\n");
        add(L"Launcher exited; drive marker OK\r\n");
        field(L"localUsbCount=", 160u); add(L"\r\n");
        host15();
        finish12(g_mock_win_h, L"videoTimerFailed");
        clean = 1u; regcode = 0u; dllGone = 1u;
        save_report683(g_mock_win_h);
        return g_saved_bytes;
    }
    /* mode 2: realistic valid 6.83 report */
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
    cfgResult683.menuOpens = 2u; cfgResult683.menuResumes = 1u;
    cfgResult683.asyncDecOk = 11u; cfgResult683.asyncDrops = 0u;
    cfgResult683.waveOpenOk = 1u; cfgResult683.waveOpenErr = 0u;
    cfgResult683.waveBufsOut = 42u; cfgResult683.waveUnderruns = 0u; cfgResult683.audDuckEvents = 1u;
    put(0xfeff);
    add(L"CEProbe 6.83 / 05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD\r\n");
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

_EDGE683_CACHE = None


def _get_edge_objs():
    global _EDGE683_CACHE
    if _EDGE683_CACHE is None:
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="edge683_ut_"))
        _EDGE683_CACHE = build_sd683.edge264_objects(td)
    return _EDGE683_CACHE


@arm_profile()
def _build_swap683_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap683_ut_"))
    (td / "observer683.h").write_text("static const unsigned char observer683[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 684))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 684)),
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
    shims_c.write_text(
        patched_mocks.replace(
            "void *LocalAlloc(unsigned int flags, unsigned int bytes) { (void)flags; (void)bytes; return 0; }\n"
            "void *LocalFree(void *ptr) { (void)ptr; return 0; }",
            "static unsigned char g683_heap[16u * 1024u * 1024u] __attribute__((aligned(64)));\n"
            "static struct { unsigned off, sz, used; } g683_allocs[512];\n"
            "static unsigned g683_heap_off = 0u, g683_live = 0u;\n"
            "void *LocalAlloc(unsigned int flags, unsigned int bytes) {\n"
            "    (void)flags;\n"
            "    unsigned sz = (bytes + 63u) & ~63u;\n"
            "    if (!sz) sz = 64u;\n"
            "    if (g683_heap_off + sz > sizeof(g683_heap)) return 0;\n"
            "    for (unsigned i = 0; i < 512u; i++) {\n"
            "        if (!g683_allocs[i].used) {\n"
            "            void *p = g683_heap + g683_heap_off;\n"
            "            g683_allocs[i].off = g683_heap_off;\n"
            "            g683_allocs[i].sz = sz;\n"
            "            g683_allocs[i].used = 1u;\n"
            "            g683_heap_off += sz;\n"
            "            g683_live++;\n"
            "            memset(p, 0, sz);\n"
            "            return p;\n"
            "        }\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
            "void *LocalFree(void *mem) {\n"
            "    if (!mem) return 0;\n"
            "    unsigned off = (unsigned)((unsigned char *)mem - g683_heap);\n"
            "    for (unsigned i = 0; i < 512u; i++) {\n"
            "        if (g683_allocs[i].used && g683_allocs[i].off == off) {\n"
            "            g683_allocs[i].used = 0u;\n"
            "            if (g683_live) g683_live--;\n"
            "            return 0;\n"
            "        }\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
            "unsigned g683_heap_live(void) { return g683_live; }",
        ).replace("void *GetProcAddressW", EXTRA_682_SHIMS_C + "\nvoid *GetProcAddressW"),
        encoding="utf-8",
    )
    main_c = td / "harness.c"
    main_c.write_text(SWAP_HARNESS_C.replace("ui681.confirm", "ui681.menuOpen") + "\n" + EXTRA_683_HARNESS_C, encoding="utf-8")

    shims_o = td / "shims.o"
    main_o = td / "harness.o"
    build.compile_arm(shims_c, shims_o, "-I", str(ROOT), "-I", str(ROOT / "net633"),
                      "-I", str(ROOT / "driver/iphone/edge264_wince"),
                      "-ffunction-sections", "-fdata-sections", "-Wno-unused-function")
    build.compile_arm(main_c, main_o, *media, "-Wno-unused-function")

    elf = td / "swap683.elf"
    keep_syms = [
        "h683_setup_strict_cvr", "h683_test_setdst_09f", "h683_test_setup_vr",
        "h683_get_cvr_stats", "h683_async_push_and_run", "h683_async_step_and_poll",
        "h683_async_reset", "h683_touch_init", "h683_ui_msg", "h683_ui_poll",
        "h683_take_touch", "h683_test_mix", "h683_heap_live", "h683_test_permanent_mode",
        "h683_test_cleanup", "h683_get_clean", "h683_get_regcode",
        "h683_get_remaining", "h683_test_prestart_home_settings",
        "h683_emit_report_mode", "h_saved_ptr", "h_report_ptr", "h_report_len",
    ]
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    edge_objs = _get_edge_objs()
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h683_setup_strict_cvr",
        *[arg for s in keep_syms for arg in ("-u", s)],
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class Model683(Model680):
    UT_HEAP_BASE = 0x03000000
    UT_HEAP_SIZE = 0x00100000

    def __init__(self, image: Path, base=0x10000000, seed=None, attach_ring=False, mfi=None):
        super().__init__(image, base=base, seed=seed, attach_ring=attach_ring, mfi=mfi)
        self.mu = self.u
        self.ring_ptr = RING_ADDR
        self.host_ptr = HOST
        self.u.mem_map(self.UT_HEAP_BASE, self.UT_HEAP_SIZE)
        self._heap_off = 0
        if attach_ring:
            self.u.mem_write(RING_ADDR, struct.pack("<I", 0x56363833))

    def alloc(self, data: bytes) -> int:
        size = (len(data) + 7) & ~7
        if size == 0:
            size = 8
        if self._heap_off + size > self.UT_HEAP_SIZE:
            raise MemoryError("Model683 test heap exhausted")
        addr = self.UT_HEAP_BASE + self._heap_off
        self._heap_off += size
        if data:
            self.u.mem_write(addr, data)
        return addr


# ---------------------------------------------------------------------------
# Test Suites
# ---------------------------------------------------------------------------
class TestNet683ProtocolAndNcm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net683_dll()

    def test_setup2_bplist_and_teardown_and_nightmode(self):
        m = Model683(self.dll_path, attach_ring=False)
        req_dict = {
            "streams": [
                {"type": 110, "streamConnectionID": 1234567890123456789},
                {"type": 100, "streamConnectionID": 9876543210, "audioFormat": 2048, "audioType": "media"},
                {"type": 101, "streamConnectionID": 42424242, "audioFormat": 64, "audioType": "default"},
            ]
        }
        req_bytes = plistlib.dumps(req_dict, fmt=plistlib.FMT_BINARY)
        req_ptr = m.alloc(req_bytes)
        out_ptr = m.alloc(b"\x00" * 512)
        out_len = m.call("ut_setup_roundtrip", req_ptr, len(req_bytes), out_ptr, 512) & 0xffffffff
        self.assertGreater(out_len, 40)
        parsed = plistlib.loads(bytes(m.mu.mem_read(out_ptr, out_len)))
        self.assertEqual(parsed, {
            "streams": [
                {"dataPort": 7003, "type": 110},
                {"controlPort": 7005, "dataPort": 7004, "streamConnectionID": 9876543210, "type": 100},
                {"controlPort": 7007, "dataPort": 7006, "streamConnectionID": 42424242, "type": 101},
            ]
        })

        # TEARDOWN parsing: audio-only 101 must NOT set all (bit 0) or 110 (bit 1)
        td_101 = plistlib.dumps({"streams": [{"type": 101}]}, fmt=plistlib.FMT_BINARY)
        td_bits = m.call("ut_parse_teardown", m.alloc(td_101), len(td_101)) & 0xffffffff
        self.assertEqual(td_bits, 1 << 3)
        td_empty = plistlib.dumps({}, fmt=plistlib.FMT_BINARY)
        self.assertEqual(m.call("ut_parse_teardown", m.alloc(td_empty), len(td_empty)) & 0xffffffff, 1)

        # setNightMode HAP-encrypted frame round-trip
        ev_key = bytes(range(32))
        wire_ptr = m.alloc(b"\x00" * 280)
        wn = m.call("ut_seal_night", m.alloc(ev_key), 1, wire_ptr, 280) & 0xffffffff
        self.assertGreater(wn, 100)
        plain, _ = hap_open_frames(ev_key, 0, bytes(m.mu.mem_read(wire_ptr, wn)))
        hdr, body = extract_rtsp_reply(plain)
        self.assertIn("POST /command RTSP/1.0", hdr)
        self.assertEqual(plistlib.loads(body), {"type": "setNightMode", "params": {"nightMode": True}})

    def test_udp_rtp_audio_decrypt_and_bad_tag_and_teardown(self):
        m = Model683(self.dll_path, attach_ring=True)
        cfg_off = m.call("sim683_get_base", 9) & 0xffffffff
        # Mirror ui683_sync_cfg(0) setting cfg683.audioEnabled = 1
        m.mu.mem_write(m.ring_ptr + cfg_off + 4, struct.pack("<I", 1))
        aud_sz = m.call("sim683_get_base", 8) & 0xffffffff
        aud_ptr = m.alloc(b"\x00" * aud_sz)
        m.mu.mem_write(aud_ptr, struct.pack("<I", 0x41363833))  # AUD683_MAGIC
        m.call("aud683_set_ring", aud_ptr)

        key100 = bytes(range(0x10, 0x30))
        key101 = bytes(range(0x40, 0x60))
        self.assertEqual(m.call("sim683_aud_setup", 100, 1, 44100, 2, m.alloc(key100)), 1)
        self.assertEqual(m.call("sim683_aud_setup", 101, 0, 24000, 1, m.alloc(key101)), 1)

        # Send valid big-endian LPCM RTP packet on port 7004 (media)
        le_samples = struct.pack("<4h", 1000, -1000, 12345, -12345)
        be_samples = struct.pack(">4h", 1000, -1000, 12345, -12345)
        pkt_ok = seal_rtp_audio(key100, 1, 44100, be_samples, b"\x01\x02\x03\x04\x05\x06\x07\x08")
        m.feed_ncm(ncm_block(make_udp_eth(55000, 7004, pkt_ok)), dt=10)

        # Send corrupted-tag RTP packet on port 7004
        bad = bytearray(pkt_ok)
        bad[15] ^= 0xff
        m.feed_ncm(ncm_block(make_udp_eth(55000, 7004, bytes(bad))), dt=10)

        # Send valid prompt packet on port 7006 + control packet on 7005
        p_be = struct.pack(">2h", 4000, -4000)
        p_le = struct.pack("<2h", 4000, -4000)
        pkt_prompt = seal_rtp_audio(key101, 2, 24000, p_be, b"\x11\x12\x13\x14\x15\x16\x17\x18")
        m.feed_ncm(ncm_block(make_udp_eth(55001, 7006, pkt_prompt)), dt=10)
        m.feed_ncm(ncm_block(make_udp_eth(55002, 7005, b"\x80\xc8\x00\x06" + b"\x00" * 24)), dt=10)

        st = _read_n683(m)
        self.assertEqual(st["AudSetup100"], 1)
        self.assertEqual(st["AudSetup101"], 1)
        self.assertEqual(st["AudRxPkts"], 3)
        self.assertEqual(st["AudDecOk"], 2)
        self.assertEqual(st["AudDecFail"], 1)
        self.assertEqual(st["AudCtrlPkts"], 1)
        self.assertEqual(st["AudLastRate"], 24000)
        self.assertEqual(st["AudLastCh"], 1)

        # Verify byte-exact LE16 PCM in AudRing683 media & prompt slots
        media_off = m.call("sim683_get_base", 10) & 0xffffffff
        prompt_off = m.call("sim683_get_base", 11) & 0xffffffff
        mlen, mrate, mch = struct.unpack("<III", m.mu.mem_read(aud_ptr + media_off, 12))
        self.assertEqual((mlen, mrate, mch), (len(le_samples), 44100, 2))
        self.assertEqual(bytes(m.mu.mem_read(aud_ptr + media_off + 12, mlen)), le_samples)
        plen, prate, pch = struct.unpack("<III", m.mu.mem_read(aud_ptr + prompt_off, 12))
        self.assertEqual((plen, prate, pch), (len(p_le), 24000, 1))
        self.assertEqual(bytes(m.mu.mem_read(aud_ptr + prompt_off + 12, plen)), p_le)

        # Audio teardown updates AudTeardown without touching P670_TeardownSeen
        m.call("sim683_aud_teardown", 101)
        st2 = _read_n683(m)
        self.assertEqual(st2["AudTeardown"], 1)
        p670_base = m.call("sim683_get_base", 1) & 0xffffffff
        self.assertEqual(m.stat(p670_base + 11), 0)  # P670_TeardownSeen == 0

    def test_usb_read_size_and_nz_other_tail_classifier(self):
        m = Model683(self.dll_path, attach_ring=True)
        cfg_off = m.call("sim683_get_base", 9) & 0xffffffff
        # Default usbReadSize == 0 -> clamps to 16384
        self.assertEqual(m.in_req[1], 16384)
        self.assertEqual(_read_n683(m)["UsbReadSz"], 16384)
        dummy_eth = make_eth_ipv6(58, b"\x80\x00\x00\x00" + b"\x00" * 16)
        valid_ntb = ncm_block(dummy_eth)
        # Verify tail classifier sees raw NCMH, NCM0, 0x86dd60, and zeros
        tail = (b"\xAA\xBB\xCC\xDD" + b"\x00\x00" + b"NCMH" + b"NCM0" + b"\x86\xDD\x60" + b"\x11" * 30)
        m.feed_ncm(valid_ntb + tail, dt=10)
        # Trigger usbReadSize = 8192 via cfg683 and complete one transfer so next submit reads 8192
        m.mu.mem_write(m.ring_ptr + cfg_off + 8, struct.pack("<I", 8192))
        m.feed_ncm(valid_ntb, dt=10)
        st = _read_n683(m)
        self.assertEqual(m.in_req[1], 8192)
        self.assertEqual(st["UsbReadSz"], 8192)
        self.assertGreaterEqual(st["TailRawNcmh"], 1)
        self.assertGreaterEqual(st["TailRawNdp"], 1)
        self.assertGreaterEqual(st["TailRawV6Eth"], 1)
        self.assertEqual(st["TailFirstOff"], 7)  # 1-based offset of "NCMH"
        self.assertEqual(st["TailZeroBytes"], 2)
        # Trigger usbReadSize = 32768 via cfg683
        m.mu.mem_write(m.ring_ptr + cfg_off + 8, struct.pack("<I", 32768))
        m.feed_ncm(valid_ntb, dt=10)
        self.assertEqual(m.in_req[1], 32768)
        self.assertEqual(_read_n683(m)["UsbReadSz"], 32768)


class TestSwap683UiVideoAudioAndReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = _build_swap683_elf()

    def _pop_touch(self):
        kp = self.elf.call("h_report_ptr")
        xp = kp + 4
        yp = kp + 8
        cmd = self.elf.call("h683_take_touch", kp, xp, yp) & 0xffffffff
        if not cmd:
            return None
        return (
            struct.unpack("<I", self.elf.mu.mem_read(kp, 4))[0],
            struct.unpack("<I", self.elf.mu.mem_read(xp, 4))[0],
            struct.unpack("<I", self.elf.mu.mem_read(yp, 4))[0],
        )

    def test_strict_fullscreen_cvr_rejects_09f_accepts_10f(self):
        self.elf.call("h683_setup_strict_cvr")
        # 0.9f MUST be rejected with rc=2 (mirroring real BHVidRenderer.dll)
        self.assertEqual(self.elf.call("h683_test_setdst_09f"), 2)
        # 6.83 vid680_setup_vr MUST pass fullscreen (0,0,1.0,1.0) and succeed
        self.assertEqual(self.elf.call("h683_test_setup_vr", 800, 480), 1)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 2), 0x3F800000)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 3), 0x3F800000)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 6), 0)  # initErr == 0

    def _ui_msg(self, msg, w, x, y, tick):
        xy = ((y & 0xffff) << 16) | (x & 0xffff)
        return self.elf.call("h683_ui_msg", msg, xy, tick, w)

    def test_async_decode_smart_idr_and_quick_menu_overlay_resume(self):
        self.elf.call("h683_setup_strict_cvr")
        self.elf.call("h683_async_reset")
        aus, _refs, _raw = _make_high_l31_sample(800, 480, 1)
        idr = aus[0]
        buf_ptr = self.elf.call("h_report_ptr")
        self.elf.mu.mem_write(buf_ptr, idr)
        # Push 2 IDRs back-to-back to verify smart IDR catch-up drops the stale first one
        self.elf.call("h683_async_push_and_run", buf_ptr, len(idr), 1, 1)
        self.elf.call("h683_async_push_and_run", buf_ptr, len(idr), 1, 1)
        self.assertEqual(self.elf.call("h683_async_step_and_poll"), 1)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 7), 1)  # asyncDecOk == 1
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 8), 1)  # asyncDrops == 1
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 5), 1)  # renOk == 1

        # Open Quick Menu via top-edge swipe down (y=12 -> y=110) -> MUST call cvrDelete!
        self.elf.call("h683_touch_init", 2000)
        self._ui_msg(0x201, 1, 300, 12, 2000)
        self._ui_msg(0x200, 1, 305, 110, 2050)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 11), 1)  # menuOpen == 1
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 1), 1)   # cvrDelete == 1
        self.assertIsNone(self._pop_touch())  # ZERO touch leaked to phone
        # Tap "继续 CarPlay" (x=400, y=160) -> MUST recreate overlay & re-present cached frame!
        self._ui_msg(0x201, 1, 400, 160, 2200)
        self._ui_msg(0x202, 0, 400, 160, 2240)
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 11), 0)  # menuOpen == 0
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 0), 2)   # cvrCreate called again
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 5), 2)   # renOk incremented instantly!
        self.assertEqual(self.elf.call("h683_get_cvr_stats", 10), 1)  # menuResumes == 1
        self.elf.call("h683_async_reset")
        self.assertEqual(self.elf.call("h683_heap_live"), 0, "async decode leaked heap")

    def test_fullscreen_1to1_touch_top_tap_and_corner_long_press(self):
        self.elf.call("h683_setup_strict_cvr")
        self.elf.call("h683_touch_init", 5000)
        # 1:1 tap at (400, 240) and far corner (790, 470)
        self._ui_msg(0x201, 1, 400, 240, 5000)
        self._ui_msg(0x202, 0, 400, 240, 5040)
        self.assertEqual(self._pop_touch(), (1, 400, 240))
        self.assertEqual(self._pop_touch(), (3, 400, 240))
        self._ui_msg(0x201, 1, 790, 470, 5100)
        self._ui_msg(0x202, 0, 790, 470, 5140)
        self.assertEqual(self._pop_touch(), (1, 790, 470))
        self.assertEqual(self._pop_touch(), (3, 790, 470))
        # Quick top-edge tap (300, 10) must pass through as DOWN+UP
        self._ui_msg(0x201, 1, 300, 10, 5200)
        self._ui_msg(0x202, 0, 300, 10, 5240)
        self.assertEqual(self._pop_touch(), (1, 300, 10))
        self.assertEqual(self._pop_touch(), (3, 300, 10))
        # Top-right corner held 1550 ms -> opens Quick Menu
        self._ui_msg(0x201, 1, 760, 20, 6000)
        self.assertEqual(self.elf.call("h683_ui_poll", 7000), 0)
        self.assertEqual(self.elf.call("h683_ui_poll", 7550), 1)

    def test_audio_resampler_and_prompt_ducking(self):
        # 44.1kHz stereo media at +8000/-8000 mixed with 24kHz mono prompt at +5000
        m_pcm = struct.pack("<16h", *([8000, -8000] * 8))
        p_pcm = struct.pack("<4h", 5000, 5000, 5000, 5000)
        base = self.elf.call("h_report_ptr")
        self.elf.mu.mem_write(base, m_pcm)
        self.elf.mu.mem_write(base + 256, p_pcm)
        cfg = struct.pack("<10I", 44100, 2, 8, 24000, 1, 4, 8, base, base + 256, base + 512)
        self.elf.mu.mem_write(base + 1024, cfg)
        rc = self.elf.call("h683_test_mix", base + 1024)
        ducks = rc >> 16
        frames = rc & 0xffff
        self.assertEqual(ducks, 1)
        self.assertEqual(frames, 8)
        out = struct.unpack("<16h", self.elf.mu.mem_read(base + 512, 32))
        # Media 8000 ducked >>2 = 2000; prompt 5000 (first sample interpolated from prev=0 -> 0, then ramps up)
        self.assertEqual(out[0], 2000)
        self.assertEqual(out[1], -2000)
        self.assertGreater(out[2], 4000)  # media ducked (2000) + ramped prompt (>2000)

    def test_prestart_home_and_settings_before_ui681_start(self):
        self.assertEqual(self.elf.call("h683_test_prestart_home_settings"), 0)

    def test_permanent_mode_and_cleanup_code(self):
        # Permanent mode must NOT stop at 200,000 ms and must NOT underflow remaining
        self.assertEqual(self.elf.call("h683_test_permanent_mode", 1, 200000), 0)
        self.assertEqual(self.elf.call("h683_get_remaining"), 0)
        # 120 s diagnostic mode MUST stop at 150,000 ms
        self.assertEqual(self.elf.call("h683_test_permanent_mode", 0, 150000), 1)
        # cleanupCode=0 on success, preserved error=5 on failure
        nbytes = self.elf.call("h683_test_cleanup", 0)
        text = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nbytes)).decode("utf-16le")
        self.assertEqual(self.elf.call("h683_get_clean"), 1)
        self.assertEqual(self.elf.call("h683_get_regcode"), 0)
        self.assertIn("RuleAbsent=1 cleanupCode=0\r\n", text)
        nbytes2 = self.elf.call("h683_test_cleanup", 5)
        text2 = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nbytes2)).decode("utf-16le")
        self.assertEqual(self.elf.call("h683_get_clean"), 0)
        self.assertEqual(self.elf.call("h683_get_regcode"), 5)
        self.assertIn("RuleAbsent=0 cleanupCode=5\r\n", text2)

    def test_report_capacity_pair_check_and_negative_matrix(self):
        # Worst-case full-load report <= 40,959 UTF-16 code units
        nbytes = self.elf.call("h683_emit_report_mode", 1, 0, 0)
        wtext = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nbytes)).decode("utf-16le")
        self.assertLessEqual(len(wtext), 40959, f"6.83 worst-case overflow: {len(wtext)}")
        wlines = wtext.lstrip("\ufeff").strip().splitlines()
        self.assertEqual(wlines[0], report683.HEADER)
        self.assertEqual(wlines[-1], "[END]")
        self.assertEqual(sum(l.strip() == "[END]" for l in wlines), 1)
        for bad in pair_check.FORBIDDEN:
            self.assertNotIn(bad, wtext)

        # Valid permanent (perm=1) and 120s (perm=0), plain and compact
        for compact in (0, 1):
            for perm in (0, 1):
                nb = self.elf.call("h683_emit_report_mode", 2, compact, perm)
                txt = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
                self.assertEqual(pair_check.assess(txt), report683.VERDICT)
                det = pair_check._assess(txt, details673=True)
                self.assertIn(f"carplay683 perm={perm} ", det)
                self.assertIn("audio683 setup100/101/td=1/1/0 rx/ok/fail/drop=100/98/2/1 ", det)

        # Negative matrix + stray row in QM92/QM93
        nb = self.elf.call("h683_emit_report_mode", 2, 1, 1)
        valid = bytes(self.elf.mu.mem_read(self.elf.call("h_saved_ptr"), nb)).decode("utf-16le")
        lines = valid.lstrip("\ufeff").strip().splitlines()
        self.assertEqual(pair_check.assess("\n".join(l for l in lines if not l.startswith("lwN683UsbReadSz="))), report683.BAD_CODE)
        self.assertEqual(pair_check.assess("\n".join(l for l in lines if not l.startswith("lwA683Menu="))), report683.BAD_CODE)
        bad_aud = [l.replace("lwN683AudDecOk=98", "lwN683AudDecOk=99") if l.startswith("lwN683AudRxPkts=") else l for l in lines]
        self.assertEqual(pair_check.assess("\n".join(bad_aud)), report683.BAD_CODE)
        bad_menu = [l.replace("lwA683Menu=2,1,", "lwA683Menu=1,2,") if l.startswith("lwA683Menu=") else l for l in lines]
        self.assertEqual(pair_check.assess("\n".join(bad_menu)), report683.BAD_CODE)

        for field_name, expect in (("QM92.TXT", "SD682_STALL_DIAG_120S"), ("QM93.TXT", "SD680_HWVID_RECOVER_120S")):
            raw = (ROOT / "reports/A4L" / field_name).read_text(encoding="utf-16")
            self.assertEqual(pair_check.assess(raw), expect)
            self.assertEqual(pair_check.assess(raw.replace("[END]", "lwN683UsbReadSz=16384\r\n[END]")), "MIXED_REPORT")


class TestStagedBinary683(unittest.TestCase):
    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD683_QA_STAGE")
        if not stage:
            self.skipTest("SD683_QA_STAGE not set")
        exe_h, helper_h = build_sd683.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(helper_h), 64)


if __name__ == "__main__":
    unittest.main()
