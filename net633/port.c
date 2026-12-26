/* Single-owner WinCE 6 ARM NCM transport. One active session; stop then reboot is allowed. */
#include "lwip/priv/tcp_priv.h"
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/ethip6.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "lwip/udp.h"
#include "lwip/ip_addr.h"
#ifdef NET640
#include "lwip/priv/nd6_priv.h"
#endif
#ifdef NET649
#include "pair649.h"
static u8_t n649InBuf[2048];
#ifdef NET669
static u8_t n649OutBuf[4096];
#elif defined(NET651)
static u8_t n649OutBuf[2048];
#else
static u8_t n649OutBuf[1024];
#endif
#endif
#include <string.h>

#ifdef NET667
#include "postm4_667_fields.h"
static unsigned st667[POSTM4_667_COUNT];
static const unsigned *pair667_stats(void) { return st667; }
void pair667_set(unsigned idx, unsigned val) {
    if (idx < POSTM4_667_COUNT) st667[idx] = val;
}
void pair667_inc(unsigned idx) {
    if (idx < POSTM4_667_COUNT) st667[idx]++;
}
#endif
#ifdef NET670
#include "postm4_670_fields.h"
static unsigned st670[POSTM4_670_COUNT];
static const unsigned *pair670_stats(void) { return st670; }
void pair670_set(unsigned idx, unsigned val) {
    if (idx < POSTM4_670_COUNT) st670[idx] = val;
}
u32_t sys_now(void);
#ifdef NET674
#include "screen674.h"
_Static_assert(SCREEN674_BASE == POSTM4_670_BASE + POSTM4_670_COUNT, "6.74 stats overlap");
static Screen674State scr674;
#ifdef NET675
#include "timeline675.h"
_Static_assert(TIMELINE675_BASE == SCREEN674_BASE + SCREEN674_COUNT, "6.75 stats overlap");
static Timeline675State tl675;
#ifdef NET676
#include "screen676.h"
_Static_assert(SCREEN676_BASE == TIMELINE675_BASE + TIMELINE675_COUNT, "6.76 stats overlap");
static Scr676 scr676;
void scr676_on_setup2_key(const uint8_t key[32], unsigned shared_ready, unsigned conn_id_ok) {
    scr676_set_key(&scr676, key, shared_ready, conn_id_ok);
}
#ifdef NET680
void vid680_set_ring(void *ring) {
    scr676.vid_ring = (VidRing680 *)ring;
}
#elif defined(NET679)
void vid679_set_ring(void *ring) {
    scr676.vid_ring = (VidRing679 *)ring;
}
#endif
#ifdef NET678
#include "cmd678.h"
_Static_assert(CMD678_BASE == SCREEN676_BASE + SCREEN676_COUNT, "6.78 stats overlap");
static Cmd678 cmd678;
static struct tcp_pcb *evPcb678;
static void cmd678_try_send_update(void) {
    uint8_t wire[416];
    size_t wn;
    err_t we;
    if (!evPcb678 || !cmd678.ev_key_ready) {
        cmd678.ev_pending_view_area = 1u;
        cmd678.st[0] |= C678_F_UPDATE_PENDING;
        return;
    }
    wn = cmd678_seal_update_view_area(&cmd678, wire, sizeof(wire));
    if (!wn) {
        cmd678.st[9]++;
        cmd678.st[0] |= C678_F_EV_WRITE_ERR;
        return;
    }
    we = tcp_write(evPcb678, wire, (u16_t)wn, TCP_WRITE_FLAG_COPY);
    if (we == ERR_OK) {
        tcp_output(evPcb678);
        cmd678.ev_pending_view_area = 0u;
        cmd678.st[8]++;
        cmd678.st[0] |= C678_F_UPDATE_SENT;
    } else {
        cmd678.st[9]++;
        cmd678.st[0] |= C678_F_EV_WRITE_ERR;
    }
    cmd678_wipe_mem(wire, sizeof(wire));
}
void cmd678_on_ev_key(const uint8_t key[32]) {
    cmd678_set_ev_key(&cmd678, key);
    if (cmd678.ev_pending_view_area && evPcb678) cmd678_try_send_update();
}
#ifdef NET684
static void port684_on_modes_changed(const uint8_t *body, size_t len);
#endif
void cmd678_on_ctrl_command(const uint8_t *body, size_t len) {
    Cmd678Kind k678 = cmd678_record_ctrl(&cmd678, body, len);
    if (k678 == CMD678_REQUEST_VIEW_AREA) {
        cmd678_try_send_update();
    }
#ifdef NET684
    else if (k678 == CMD678_MODES_CHANGED) {
        port684_on_modes_changed(body, len);
    }
#endif
}
void cmd678_on_wipe(void) {
    cmd678_wipe_mem(cmd678.ev_write_key, sizeof(cmd678.ev_write_key));
    cmd678.ev_key_ready = 0u;
    cmd678.ev_pending_view_area = 0u;
}
#ifdef NET680
#include "net680_fields.h"
_Static_assert(NET680_BASE == CMD678_BASE + CMD678_COUNT, "6.80 stats overlap");
static unsigned d680[NET680_COUNT];
static u16_t ntpPeerPort680;
static u32_t ntpLastTxMs680;
static struct tcp_pcb *scrPcb680;
static u32_t scrAcceptMs680;
static unsigned fkfSent680;
static u32_t ctrlAcceptMs680, ctrlLastRxMs680, ctrlFinRstAt680;
static unsigned rxJustActive680;
static u8_t rxStream680[65536];
static unsigned rxStreamLen680, rxOptPad680;
#ifdef NET681
#include "touch681_net.h"
#endif
#ifdef NET682
#include "net682_fields.h"
_Static_assert(NET682_BASE == NET680_BASE + NET680_COUNT, "6.82 stats overlap");
static unsigned d682[NET682_COUNT];
static unsigned curUsbCount682, curPrevNtb682;
static unsigned tail_kind682(const u8_t *buf, unsigned n) {
    if (!n) return N682_TAIL_NONE;
    if (n >= 4u && !memcmp(buf, "NCMH", 4)) return N682_TAIL_NCMH_BAD;
    if (n >= 4u && (!memcmp(buf, "NCM0", 4) || !memcmp(buf, "NCM1", 4))) return N682_TAIL_NDP_SIG;
    if (n >= 14u && buf[12] == 0x86u && buf[13] == 0xddu) return N682_TAIL_IPV6_ETH;
    unsigned nz = 0, lead_zero = 1;
    for (unsigned i = 0; i < n; i++) {
        if (buf[i]) { nz = 1; if (i < 4u) lead_zero = 0; break; }
    }
    if (!nz) return N682_TAIL_ALL_ZERO;
    if (n >= 4u && lead_zero) return N682_TAIL_ZERO_LEAD;
    return N682_TAIL_NZ_OTHER;
}
#endif
#ifdef NET683
#include "net683_fields.h"
#include "aud683_ring.h"
_Static_assert(NET683_BASE == NET682_BASE + NET682_COUNT, "6.83 stats overlap");
static unsigned d683[NET683_COUNT];
#ifdef NET684
#include "net684_fields.h"
_Static_assert(NET684_BASE == NET683_BASE + NET683_COUNT, "6.84 stats overlap");
static unsigned d684[NET684_COUNT];
static unsigned lastKfGen684, lastKfTxMs684, changeModesSent684;
#ifdef NET693
static unsigned lastIdrMs693, lastIdrCount693, lastDecErr693, lastPeriodicKfMs693;
#ifdef NET695
static unsigned lastResumeKf695;
#endif
#endif
void port684_on_info_audio_res(void) {
    d684[N684_Flags] |= N684_F_INFO_AUDIO_RES;
}
void port684_on_audio_buf(uint32_t sz) {
    d684[N684_AudBufSz] = sz;
    d684[N684_Flags] |= N684_F_AUD_BUF_SENT;
}
#ifdef NET687
#include "net687_fields.h"
_Static_assert(NET687_BASE == NET684_BASE + NET684_COUNT, "6.87 stats overlap");
static unsigned d687[NET687_COUNT];
static unsigned scrPendingRecved687, scrHoldSinceMs687, scrBpActive687;
#endif
#ifdef NET688
#include "net688_fields.h"
_Static_assert(NET688_BASE == NET687_BASE + NET687_COUNT, "6.88 stats overlap");
static unsigned d688[NET688_COUNT];
static struct udp_pcb *kaPcb688;
static unsigned focusSent688, ntpSynced688, scrDripCounted688;
static int32_t ntpOffSec688;
#endif
static void port684_on_modes_changed(const uint8_t *body, size_t len) {
    if (cmd684_check_modes_audio_owner(body, len)) {
        d684[N684_AudOwnerPhone] = 1u;
    }
#ifdef NET687
    {
        uint32_t ent = cmd687_get_modes_audio_entity(body, len);
        if (ent > 0u) {
            uint32_t pk = d687[N687_ModesAudEnt];
            uint32_t first = pk & 0x0fu;
            uint32_t last = (pk >> 4) & 0x0fu;
            uint32_t flips = (pk >> 8) & 0xffu;
            uint32_t c1 = (pk >> 16) & 0xffu;
            uint32_t c2 = (pk >> 24) & 0xffu;
            if (first == 0u) first = ent;
            else if (last != ent && flips < 255u) flips++;
            last = ent;
            if (ent == 1u && c1 < 255u) c1++;
            else if (ent == 2u && c2 < 255u) c2++;
            d687[N687_ModesAudEnt] = first | (last << 4) | (flips << 8) | (c1 << 16) | (c2 << 24);
        }
    }
#endif
}
#ifdef NET687
unsigned port687_video_res_mode(void) {
    if (scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC) {
        unsigned rm = scr676.vid_ring->cfg687.video_res_mode;
#ifdef NET693
        return rm <= 3u ? rm : 0u;
#else
        return rm <= 2u ? rm : 0u;
#endif
    }
    return 0u;
}
void port687_on_info_res(unsigned mode) {
#ifdef NET693
    d687[N687_InfoResMode] = (mode <= 3u) ? (mode + 1u) : 1u;
#else
    d687[N687_InfoResMode] = (mode <= 2u) ? (mode + 1u) : 1u;
#endif
}
#ifdef NET696
unsigned port696_active_info_res_mode(void) {
    unsigned irm = d687[N687_InfoResMode];
    if (irm >= 1u && irm <= 4u) return irm;
    return port687_video_res_mode() + 1u;
}
#endif
void port687_on_setup_stream(uint32_t type, uint32_t is_aud, uint64_t fmt) {
    if (type == 110u) d687[N687_SetupStreamMask] |= N687_SS_110;
    else if (type == 100u) d687[N687_SetupStreamMask] |= N687_SS_100;
    else if (type == 101u) d687[N687_SetupStreamMask] |= N687_SS_101;
    else if (type == 102u) d687[N687_SetupStreamMask] |= N687_SS_102;
    else if (type == 103u) d687[N687_SetupStreamMask] |= N687_SS_103;
    else d687[N687_SetupStreamMask] |= N687_SS_OTHER;
    if (is_aud) {
        d687[N687_AudSetupSeen]++;
        if (fmt) d687[N687_AudFmtSeen] = (unsigned)(fmt & 0xffffffffu);
    }
}
void port687_on_aud_reject(uint32_t bit) {
    d687[N687_AudSetupRejMask] |= bit;
}
static void scr687_release_bp(unsigned now_ms, int timed_out) {
    unsigned rem = scrPendingRecved687;
    if (rem > 0u) {
        if (scrHoldSinceMs687) {
            unsigned held = (unsigned)(now_ms - scrHoldSinceMs687);
            if (held > d687[N687_BpMaxHoldMs]) d687[N687_BpMaxHoldMs] = held;
        }
        if (timed_out) d687[N687_BpTimeouts]++;
        if (scrPcb680) {
            while (rem > 0u) {
                u16_t chunk = rem > 32768u ? 32768u : (u16_t)rem;
                tcp_recved(scrPcb680, chunk);
                rem -= chunk;
            }
        }
    }
    scrPendingRecved687 = 0u;
    scrHoldSinceMs687 = 0u;
    scrBpActive687 = 0u;
#ifdef NET688
    scrDripCounted688 = 0u;
#endif
}
#ifdef NET688
unsigned port688_audio_profile(void) {
    if (scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC) {
        unsigned ap = scr676.vid_ring->cfg688.audio_profile;
        return ap <= 1u ? ap : 0u;
    }
    return 0u;
}
void port688_on_info_audio_profile(unsigned prof) {
    d688[N688_InfoAudioProfile] = prof <= 1u ? prof : 0u;
}
void port688_on_setup1_flags(uint32_t flags) {
    d688[N688_Setup1Flags] |= flags;
}
void port688_on_aud_rate(uint32_t type, uint32_t rate) {
    if (type == 100u) d688[N688_AudSetup100Rate] = rate;
    else if (type == 101u) d688[N688_AudSetup101Rate] = rate;
}
static void ka_recv688(void *arg, struct udp_pcb *upcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)upcb; (void)addr; (void)port;
    if (!p) return;
    d688[N688_KaRx]++;
    pbuf_free(p);
}
static void scr688_drip_bp(unsigned now_ms) {
    u16_t drip = scrPendingRecved687 > 4096u ? 4096u : (u16_t)scrPendingRecved687;
    if (!drip) return;
    if (scrHoldSinceMs687) {
        unsigned held = (unsigned)(now_ms - scrHoldSinceMs687);
        if (held > d687[N687_BpMaxHoldMs]) d687[N687_BpMaxHoldMs] = held;
    }
    if (scrPcb680) tcp_recved(scrPcb680, drip);
    scrPendingRecved687 -= drip;
    scrHoldSinceMs687 = now_ms ? now_ms : 1u;
    if (!scrDripCounted688) { d687[N687_BpTimeouts]++; scrDripCounted688 = 1u; }
    d688[N688_BpDrips]++;
    if (scrPendingRecved687 == 0u) {
        scrHoldSinceMs687 = 0u;
        scrBpActive687 = 0u;
        scrDripCounted688 = 0u;
    }
}
#endif
#endif
#endif
static AudRing683 *audRing683;
static struct udp_pcb *audDataPcb683[2], *audCtrlPcb683[2];
typedef struct {
    uint8_t key[32];
    uint32_t active, is_media, rate, ch;
} AudStream683;
static AudStream683 audStream683[2];
static u8_t audPktBuf683[AUD683_SLOT_CAP + 36u];
static u8_t audPlainBuf683[AUD683_SLOT_CAP];
static unsigned nightGenSent683, nightInitSent683;

void aud683_set_ring(void *ring) {
    AudRing683 *r = (AudRing683 *)ring;
    audRing683 = (r && r->magic == AUD683_MAGIC) ? r : 0;
}

unsigned aud683_is_enabled(void) {
    if (scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC) {
        return scr676.vid_ring->cfg683.audioEnabled ? 1u : 0u;
    }
    return 1u;
}

static unsigned usb_read_size683(void) {
    unsigned sz = 16384u;
    if (scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC) {
        unsigned req = scr676.vid_ring->cfg683.usbReadSize;
        if (req == 8192u || req == 16384u || req == 32768u) sz = req;
    }
    if (sz > 32768u) sz = 32768u;
    d683[N683_UsbReadSz] = sz;
    return sz;
}

int aud683_on_setup(unsigned type, unsigned is_media, unsigned rate, unsigned ch, const uint8_t key[32]) {
    unsigned idx = (type == 100u) ? 0u : (type == 101u) ? 1u : 99u;
    unsigned ch_idx;
    if (idx > 1u || !key || ch < 1u || ch > 2u || rate < 8000u || rate > 48000u) return 0;
    aud683_wipe_mem(&audStream683[idx], sizeof(audStream683[idx]));
    memcpy(audStream683[idx].key, key, 32u);
    audStream683[idx].active = 1u;
    audStream683[idx].is_media = (idx == 0u && is_media) ? 1u : 0u;
    audStream683[idx].rate = rate;
    audStream683[idx].ch = ch;
    if (idx == 0u) d683[N683_AudSetup100]++;
    else d683[N683_AudSetup101]++;
    d683[N683_AudLastRate] = rate;
    d683[N683_AudLastCh] = ch;
    ch_idx = audStream683[idx].is_media ? AUD683_MEDIA : AUD683_PROMPT;
    if (audRing683 && audRing683->magic == AUD683_MAGIC) {
        audRing683->ch[ch_idx].rate = rate;
        audRing683->ch[ch_idx].channels = ch;
        audRing683->ch[ch_idx].gen++;
        aud683_barrier();
        audRing683->ch[ch_idx].active = 1u;
    }
    return 1;
}

void aud683_on_teardown(unsigned type) {
    unsigned idx = (type == 100u) ? 0u : (type == 101u) ? 1u : 99u;
    if (idx > 1u) return;
    if (audStream683[idx].active) {
        unsigned ch_idx = audStream683[idx].is_media ? AUD683_MEDIA : AUD683_PROMPT;
        aud683_wipe_mem(&audStream683[idx], sizeof(audStream683[idx]));
        d683[N683_AudTeardown]++;
        if (audRing683 && audRing683->magic == AUD683_MAGIC) {
            unsigned other = 1u - idx;
            unsigned other_same = audStream683[other].active &&
                ((audStream683[other].is_media ? AUD683_MEDIA : AUD683_PROMPT) == ch_idx);
            if (!other_same) audRing683->ch[ch_idx].active = 0u;
        }
    }
}

static void aud683_udp_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    unsigned idx = (unsigned)(uintptr_t)arg;
    AudStream683 *st;
    u16_t tot;
    (void)pcb; (void)addr; (void)port;
    if (!p) return;
    tot = p->tot_len;
    if (idx > 1u || tot > sizeof(audPktBuf683)) {
        pbuf_free(p);
        return;
    }
    pbuf_copy_partial(p, audPktBuf683, tot, 0u);
    pbuf_free(p);
    d683[N683_AudRxPkts]++;
    st = &audStream683[idx];
    if (!st->active || tot < 36u) {
        aud683_wipe_mem(audPktBuf683, tot);
        return;
    }
    if (!aud683_is_enabled()) {
        aud683_wipe_mem(audPktBuf683, tot);
        return;
    }
    {
        unsigned cipher_len = (unsigned)tot - 36u;
        uint8_t nonce[12], tag_calc[16], diff = 0u;
        unsigned i;
        nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0u;
        memcpy(nonce + 4, audPktBuf683 + tot - 8u, 8u);
        if (cipher_len > 0u) memcpy(audPlainBuf683, audPktBuf683 + 12u, cipher_len);
        br_poly1305_ctmul32_run(st->key, nonce, audPlainBuf683, cipher_len,
                                audPktBuf683 + 4u, 8u, tag_calc, br_chacha20_ct_run, 0);
        for (i = 0u; i < 16u; i++) {
            diff |= (uint8_t)(tag_calc[i] ^ audPktBuf683[12u + cipher_len + i]);
        }
        if (diff != 0u) {
            d683[N683_AudDecFail]++;
        } else {
            unsigned ch_idx = st->is_media ? AUD683_MEDIA : AUD683_PROMPT;
            /* Big-endian 16-bit LPCM -> little-endian 16-bit LPCM for WinCE waveOut. */
            for (i = 0u; i + 1u < cipher_len; i += 2u) {
                u8_t tmp = audPlainBuf683[i];
                audPlainBuf683[i] = audPlainBuf683[i + 1u];
                audPlainBuf683[i + 1u] = tmp;
            }
            d683[N683_AudDecOk]++;
            if (audRing683 && audRing683->magic == AUD683_MAGIC && !audRing683->stop_flag) {
                if (!aud683_push(audRing683, ch_idx, audPlainBuf683, cipher_len & ~1u, st->rate, st->ch)) {
                    d683[N683_AudDropFull]++;
                }
            }
        }
        aud683_wipe_mem(nonce, sizeof(nonce));
        aud683_wipe_mem(tag_calc, sizeof(tag_calc));
        aud683_wipe_mem(audPlainBuf683, cipher_len);
        aud683_wipe_mem(audPktBuf683, tot);
    }
}

static void aud683_ctrl_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)pcb; (void)addr; (void)port;
    if (p) {
        d683[N683_AudCtrlPkts]++;
        pbuf_free(p);
    }
}

static void tail_scan683(const u8_t *buf, unsigned n, int is_max) {
    unsigned first_off = 0u, zeros = 0u, i;
    if (n < 16u) return;
    for (i = 0u; i < n; i++) {
        if (!buf[i]) zeros++;
        if (i + 4u <= n) {
            if (!memcmp(buf + i, "NCMH", 4)) {
                d683[N683_TailRawNcmh]++;
                if (!first_off) first_off = i + 1u;
            } else if (!memcmp(buf + i, "NCM0", 4) || !memcmp(buf + i, "NCM1", 4)) {
                d683[N683_TailRawNdp]++;
                if (!first_off) first_off = i + 1u;
            }
        }
        if (i + 3u <= n && buf[i] == 0x86u && buf[i + 1u] == 0xddu && buf[i + 2u] == 0x60u) {
            d683[N683_TailRawV6Eth]++;
            if (!first_off) first_off = i + 1u;
        }
    }
    if (is_max) {
        d683[N683_TailFirstOff] = first_off;
        d683[N683_TailZeroBytes] = zeros;
    }
}
#endif
void cmd680_on_ev_read_key(const uint8_t key[32]) {
    cmd680_set_ev_read_key(&cmd678, key);
    d680[N680_Flags] |= N680_F_EV_RKEY_OK;
}
void port680_on_setup1_timing(unsigned peer_port) {
    if (peer_port > 0u && peer_port <= 65535u) {
        ntpPeerPort680 = (u16_t)peer_port;
        d680[N680_PeerTimingPort] = peer_port;
        d680[N680_Flags] |= N680_F_PEER_TIMING;
    }
}
void port680_on_seed_mixed(void) {
    d680[N680_Flags] |= N680_F_SEED_MIXED;
}
#endif
static void ev_err678(void *arg, err_t err) {
    (void)err;
    if (evPcb678 == arg) {
#ifdef NET681
        touch681_reset(0);
#endif
        evPcb678 = 0;
        cmd678_on_ev_close(&cmd678);
    }
}
#endif
#endif
static void scr_err675(void *arg, err_t err) {
    (void)err;
#ifdef NET680
#ifdef NET681
    if(scrPcb680==arg)touch681_reset(1);
#endif
#ifdef NET687
    if (scrPcb680 == arg) { scrPendingRecved687 = 0u; scrHoldSinceMs687 = 0u; scrBpActive687 = 0u; }
#ifdef NET688
    if (scrPcb680 == arg) scrDripCounted688 = 0u;
#endif
#endif
    if (scrPcb680 == arg) scrPcb680 = 0;
#endif
    int was_active = (scr674.activePcb == arg);
    scr674_on_err(&scr674, arg, sys_now());
    tl675_on_scr_close(&tl675, &scr674, arg, was_active, sys_now());
}
#else
static void scr_err674(void *arg, err_t err) {
    (void)err;
    scr674_on_err(&scr674, arg, sys_now());
}
#endif
#endif
void pair670_inc(unsigned idx) {
    if (idx < POSTM4_670_COUNT) st670[idx]++;
#ifdef NET675
    if (idx == P670_Setup1Seen) tl675_on_ctrl_stage(&tl675, 0u, sys_now());
    else if (idx == P670_RecordSeen) tl675_on_ctrl_stage(&tl675, 1u, sys_now());
    else if (idx == P670_Setup2Seen) tl675_on_ctrl_stage(&tl675, 2u, sys_now());
#endif
}
static struct tcp_pcb *evListen670, *scrListen670;
static struct udp_pcb *ntpPcb670;
static err_t ev_recv670(void *arg, struct tcp_pcb *p, struct pbuf *data, err_t err) {
    (void)arg; (void)err;
    if (!data) {
#ifdef NET678
#ifdef NET681
        if(evPcb678==p)touch681_reset(0);
#endif
        if (evPcb678 == p) { evPcb678 = 0; cmd678_on_ev_close(&cmd678); }
#endif
        tcp_close(p); return ERR_OK;
    }
    st670[P670_EvRxBytes] += data->tot_len;
#ifdef NET680
    if (evPcb678 == p && cmd678.ev_read_key_ready) {
        u8_t ein[512], eout[512];
        u16_t off = 0, rem = data->tot_len;
        while (rem > 0) {
            u16_t chunk = rem < (u16_t)sizeof(ein) ? rem : (u16_t)sizeof(ein);
            pbuf_copy_partial(data, ein, chunk, off);
            size_t wn = cmd680_on_ev_rx(&cmd678, ein, chunk, eout, sizeof(eout));
            if (wn > 0 && tcp_write(p, eout, (u16_t)wn, TCP_WRITE_FLAG_COPY) == ERR_OK) {
                tcp_output(p);
                d680[N680_EvRxReply]++;
            }
            cmd678_wipe_mem(ein, chunk);
            if (wn) cmd678_wipe_mem(eout, wn);
            off = (u16_t)(off + chunk);
            rem = (u16_t)(rem - chunk);
        }
    }
#endif
    tcp_recved(p, data->tot_len); pbuf_free(data); return ERR_OK;
}
static err_t ev_accept670(void *arg, struct tcp_pcb *p, err_t err) {
    (void)arg;
    if (!p || err != ERR_OK) return ERR_VAL;
#ifdef NET673
    tcp_nagle_disable(p);
#endif
    st670[P670_EvAccepted]++;
#ifdef NET678
#ifdef NET681
    if(evPcb678)touch681_reset(0);
#endif
    evPcb678 = p;
    tcp_arg(p, p);
    tcp_err(p, ev_err678);
    cmd678_on_ev_accept(&cmd678);
#ifdef NET683
    nightGenSent683 = 0u;
    nightInitSent683 = 0u;
#endif
#ifdef NET684
    lastKfGen684 = 0u;
    lastKfTxMs684 = 0u;
#ifdef NET693
    lastIdrMs693 = 0u;
    lastIdrCount693 = 0u;
    lastDecErr693 = 0u;
    lastPeriodicKfMs693 = 0u;
#ifdef NET695
    lastResumeKf695 = 0u;
#endif
#endif
    changeModesSent684 = 0u;
#endif
    if (cmd678.ev_pending_view_area && cmd678.ev_key_ready) cmd678_try_send_update();
#endif
    tcp_recv(p, ev_recv670);
    return ERR_OK;
}
static err_t scr_recv670(void *arg, struct tcp_pcb *p, struct pbuf *data, err_t err) {
    (void)arg; (void)err;
    if (!data) {
#ifdef NET680
#ifdef NET681
        if(scrPcb680==p)touch681_reset(1);
#endif
#ifdef NET687
        if (scrPcb680 == p) { scrPendingRecved687 = 0u; scrHoldSinceMs687 = 0u; scrBpActive687 = 0u; }
#ifdef NET688
    if (scrPcb680 == p) scrDripCounted688 = 0u;
#endif
#endif
        if (scrPcb680 == p) scrPcb680 = 0;
#endif
#ifdef NET674
#ifdef NET675
        int was_active = (scr674.activePcb == p);
#endif
        scr674_on_eof(&scr674, p, sys_now());
#ifdef NET675
        tl675_on_scr_close(&tl675, &scr674, p, was_active, sys_now());
#endif
#endif
        tcp_close(p); return ERR_OK;
    }
#ifdef NET687
    u16_t rx_tot687 = data->tot_len;
#endif
    st670[P670_ScrRxBytes] += data->tot_len;
#ifdef NET674
    for (struct pbuf *q = data; q; q = q->next) {
#ifdef NET675
        unsigned prev_cands = scr674.st[S674_VideoCandMsgs];
#endif
        scr674_on_segment(&scr674, p, (const unsigned char *)q->payload, (unsigned)q->len, sys_now());
#ifdef NET675
        tl675_on_scr_segment(&tl675, &scr674, p, prev_cands, (unsigned)q->len, sys_now());
#endif
#ifdef NET676
#ifdef NET681
        {
            Touch681 *t=touch681_link();
            if(t)t681_measure_rx(t,(unsigned)q->len,scr674.st[S674_VideoCandMsgs]-prev_cands);
        }
#endif
        scr676_on_segment(&scr676, (uintptr_t)p, (const uint8_t *)q->payload, (uint32_t)q->len);
#endif
    }
#endif
#ifdef NET688
    pbuf_free(data);
    if (scrPcb680 == p && scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC &&
        scr676.vid_ring->cfg687.tcp_bp_enabled) {
        uint32_t occ = (uint32_t)(scr676.vid_ring->wr_seq - scr676.vid_ring->rd_seq);
#ifdef NET690
        if (occ >= 5u || scrBpActive687) {
#elif defined(NET689)
        if (occ >= 2u || scrBpActive687) {
#else
        if (occ >= 3u || scrBpActive687) {
#endif
            if (!scrBpActive687) {
                scrBpActive687 = 1u;
                scrHoldSinceMs687 = sys_now() ? sys_now() : 1u;
                d687[N687_BpPauses]++;
            }
            scrPendingRecved687 += (unsigned)rx_tot687;
            return ERR_OK;
        }
    }
    if (scrPcb680 == p && scrPendingRecved687 > 0u) scr687_release_bp(sys_now(), 0);
    tcp_recved(p, rx_tot687); return ERR_OK;
#elif defined(NET687)
    pbuf_free(data);
    if (scrPcb680 == p && scr676.vid_ring && scr676.vid_ring->magic == VID680_MAGIC &&
        scr676.vid_ring->cfg687.tcp_bp_enabled) {
        uint32_t occ = (uint32_t)(scr676.vid_ring->wr_seq - scr676.vid_ring->rd_seq);
        if ((occ >= 5u || scrBpActive687) && scrPendingRecved687 + (unsigned)rx_tot687 <= 49152u) {
            if (!scrBpActive687) {
                scrBpActive687 = 1u;
                scrHoldSinceMs687 = sys_now() ? sys_now() : 1u;
                d687[N687_BpPauses]++;
            }
            scrPendingRecved687 += (unsigned)rx_tot687;
            return ERR_OK;
        }
    }
    if (scrPcb680 == p && scrPendingRecved687 > 0u) scr687_release_bp(sys_now(), 0);
    tcp_recved(p, rx_tot687); return ERR_OK;
#else
    tcp_recved(p, data->tot_len); pbuf_free(data); return ERR_OK;
#endif
}
static err_t scr_accept670(void *arg, struct tcp_pcb *p, err_t err) {
    (void)arg;
    if (!p || err != ERR_OK) return ERR_VAL;
#ifdef NET673
    tcp_nagle_disable(p);
#endif
    st670[P670_ScrAccepted]++;
#ifdef NET674
    scr674_on_accept(&scr674, p, sys_now());
    tcp_arg(p, p);
#ifdef NET680
#ifdef NET681
    if(scrPcb680)touch681_reset(1);
#endif
    scrPcb680 = p;
    scrAcceptMs680 = sys_now();
    fkfSent680 = 0;
#ifdef NET687
    scrPendingRecved687 = 0u;
    scrHoldSinceMs687 = 0u;
    scrBpActive687 = 0u;
#ifdef NET688
    scrDripCounted688 = 0u;
#endif
#endif
#endif
#ifdef NET675
    tl675_on_scr_accept(&tl675, &scr674, sys_now());
#ifdef NET676
    scr676_on_accept(&scr676, (uintptr_t)p);
#endif
    tcp_err(p, scr_err675);
#else
    tcp_err(p, scr_err674);
#endif
#endif
    tcp_recv(p, scr_recv670);
    return ERR_OK;
}
static void ntp_recv670(void *arg, struct udp_pcb *upcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg;
    if (!p) return;
    st670[P670_NtpRx]++;
    if (p->tot_len >= 32) {
        u8_t m[32], a[32];
        pbuf_copy_partial(p, m, 32, 0);
        if (m[1] == 210) {
            memset(a, 0, sizeof(a));
            a[0] = 0x80; a[1] = 211; a[2] = 0; a[3] = 7;
            memcpy(a + 8, m + 24, 8);
            u32_t now = sys_now();
#ifdef NET688
            u32_t sec = 0x83AA7E80u + (now / 1000u) + (ntpSynced688 ? (u32_t)ntpOffSec688 : 0u);
#else
            u32_t sec = 0x83AA7E80u + (now / 1000u);
#endif
            u32_t frac = (now % 1000u) * 4294967u;
            a[16] = (u8_t)(sec >> 24); a[17] = (u8_t)(sec >> 16); a[18] = (u8_t)(sec >> 8); a[19] = (u8_t)sec;
            a[20] = (u8_t)(frac >> 24); a[21] = (u8_t)(frac >> 16); a[22] = (u8_t)(frac >> 8); a[23] = (u8_t)frac;
            memcpy(a + 24, a + 16, 8);
            struct pbuf *rp = pbuf_alloc(PBUF_TRANSPORT, 32, PBUF_RAM);
            if (rp) {
                if (pbuf_take(rp, a, 32) == ERR_OK && udp_sendto(upcb, rp, addr, port) == ERR_OK)
                    st670[P670_NtpTx]++;
                pbuf_free(rp);
            }
        }
#ifdef NET688
        else if (m[1] == 211) {
            u32_t psec = ((u32_t)m[24] << 24) | ((u32_t)m[25] << 16) | ((u32_t)m[26] << 8) | (u32_t)m[27];
            u32_t lsec = 0x83AA7E80u + (sys_now() / 1000u);
            if (psec >= 0x83AA7E80u) {
                ntpOffSec688 = (int32_t)(psec - lsec);
                ntpSynced688 = 1u;
                d688[N688_NtpSyncOk]++;
            }
        }
#endif
    }
    pbuf_free(p);
}
#endif

static struct netif iface;
static u32_t clock_ms;
u32_t sys_now(void){return clock_ms;}
static unsigned state;
static struct tcp_pcb *listener;
static unsigned seq633;
static u8_t hardware[6];
static unsigned netif_added;
static unsigned rxBlocks,rxPad,rxMulti,txPad;
static unsigned lastFeedErr,maxFrame,rxTailMax,rxTailNZ;
static unsigned tailSamples,tailZero,tailPrint,tailNonAscii,tailMaxRunZero;
static unsigned frIPv6,frUDP,frTCP,frICMP6,frOther,frNonIP,frMDNS,frMLD,frNS,frNA,frRA,frRS;
static unsigned mdQuery,mdReply,mdQAirplay,mdQRaop,mdQSvc,mdQOther,mdOther;
static unsigned mdOLabLen,mdOLabCnt,mdOUnderscore,mdOAlpha,mdOOtherChar;
static unsigned mdQCompanion,mdQCtrl,mdQCarplay,mdQRemoted,mdQMobdev;
static unsigned frOtherNHHop,frOtherNHOpt,frOtherNHFrag,frOtherNHOther,frOtherNHLast;
static unsigned frExtWalked,frExtUDP,frExtTCP,frExtICMP6,frExtOther,frExtBad;
unsigned syn7000;
/* 6.39: remembered peer link-local (never reported) and neighbour probe */
static unsigned phoneSeen,nsSent,naMatch;
static u8_t phone6[16];
static unsigned queued,submitted,full,shortWrite,writeError,cancelled,nonFirst,fragHead,unclassified,otherAddr,otherPort,saFull,nsFull,naFull;
#ifdef NET680
#define TX633_CAP 32u
#else
#define TX633_CAP 8u
#endif
static unsigned txlen[TX633_CAP];
static unsigned pending,writing,since,index633,previous,started,cancelling,stopping;
#ifdef NET673
static unsigned inPending673,inCancelling673,outPending673,outCancelling673,outSince673;
#endif
#ifdef NET640
static unsigned inSubmitted,ndState,ndSeen,ndChanges,ndQueued;
static unsigned dstAny,dstTCP,dst7000,dstUDP,dstICMP6;
#ifdef NET645
static unsigned outTimeoutCancel,outStopCancel,inTimeoutCancel,inStopCancel,maxOutWaitMs;
#endif
#ifdef NET647
static unsigned n647FirstEth,n647Arp,n647Ipv4,n647OtherEth;
static unsigned n647V4Udp,n647V4Tcp,n647V4Syn,n647V4Syn7000,n647V4Icmp,n647V4Dhcp,n647V4Mdns;
#endif
#ifdef NET648
static unsigned n648PostAccBlocks,n648PostAccV6,n648PostAccNonIP,n648PostAccTx;
static unsigned n648TcpFlags,n648TcpMaxPay,n648FragProto,n648TcpState;
static unsigned n648FirstMethod,n648FirstPath;
#endif
/* Observe only link-local peer state. Never retain an address or MAC in the report. */
static void nd640_sample(void){
    unsigned st=0,queued=0;
    if(state==1 && netif_added && phoneSeen){
        for(unsigned i=0;i<LWIP_ND6_NUM_NEIGHBORS;i++){
            const struct nd6_neighbor_cache_entry *e=&neighbor_cache[i];
            if(e->state!=ND6_NO_ENTRY && e->netif==&iface &&
               !memcmp(&e->next_hop_address,phone6,16)){
                st=e->state; if(st>ND6_PROBE) st=6;
                if(e->q) queued=1;
                break;
            }
        }
    }
    if(st!=ndState){ndState=st;ndChanges++;ndSeen|=1u<<st;}
    if(queued)ndQueued++;
}
#ifdef NET650
static void nd650_seed(const u8_t src6[16], const u8_t mac[6]) {
    if(!netif_added) return;
    if((mac[0]&1u) || !(mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5])) return;
    int free_idx=-1;
    for(unsigned i=0;i<LWIP_ND6_NUM_NEIGHBORS;i++){
        struct nd6_neighbor_cache_entry *e=&neighbor_cache[i];
        if(e->state==ND6_NO_ENTRY){ if(free_idx<0) free_idx=(int)i; continue; }
        if(e->netif==&iface && !memcmp(&e->next_hop_address.addr,src6,16)){
            memcpy(e->lladdr,mac,6);
            if(!e->q){
                e->state=ND6_REACHABLE;
                e->counter.reachable_time=reachable_time ? reachable_time : 30000u;
            }
            return;
        }
    }
    if(free_idx>=0){
        struct nd6_neighbor_cache_entry *e=&neighbor_cache[free_idx];
        memset(e,0,sizeof(*e));
        memcpy(&e->next_hop_address.addr,src6,16);
        ip6_addr_assign_zone(&e->next_hop_address,IP6_UNICAST,&iface);
        e->netif=&iface;
        memcpy(e->lladdr,mac,6);
        e->state=ND6_REACHABLE;
        e->counter.reachable_time=reachable_time ? reachable_time : 30000u;
    }
}
#endif
#endif
#ifdef NET652
#include "first652.h"
#endif
static void stop633(void);
static void tick(unsigned elapsed){
    if(state!=1)return;
    clock_ms+=elapsed;sys_check_timeouts();
#ifdef NET674
    scr674_check_10s(&scr674, clock_ms);
#endif
#ifdef NET652
    if(tcp_active_pcbs || d652[D652_LastStateMask]) states652();
#endif
#ifdef NET640
    nd640_sample();
#endif
}
unsigned accepted,received,closed,failed;
unsigned char rx[32768],tx[TX633_CAP][2048];
unsigned ntx;
#ifdef NET656
#include "postm4_656_fields.h"
#endif
#ifdef NET657
#include "postm4_657_fields.h"
#endif
#ifdef NET658
#include "postm4_658_fields.h"
#endif
#ifdef NET653
#include "delivery653.h"
#endif
#ifdef NET654
#include "events654.h"
#endif
#ifdef NET660
#include "link660.h"
#endif
#ifdef NET661
#include "link661.h"
#endif
#ifdef NET662
#include "link662.h"
#endif
#ifdef NET663
#include "link663.h"
#endif
#ifdef NET655
#include "verify655_fields.h"
#endif
static unsigned le(const u8_t *p){return p[0]+256u*p[1];}
static void put(u8_t *p,unsigned x){p[0]=x;p[1]=x>>8;}
static err_t emit(struct netif *n,struct pbuf *p){
    unsigned size=p->tot_len;
    if(ntx>=TX633_CAP || size<14 || size>1600)return ERR_BUF;
    u8_t *b=tx[ntx];
    unsigned len=30+size;
    if(len>=sizeof tx[0])return ERR_BUF;
    memset(b,0,30);
    memcpy(b,"NCMH",4);put(b+4,12);put(b+6,seq633++);put(b+8,len);put(b+10,12);
    memcpy(b+12,"NCM0",4);put(b+16,16);put(b+20,30);put(b+22,size);
    if(pbuf_copy_partial(p,b+30,size,0)!=size)return ERR_BUF;
    /* A block whose length is a multiple of 512 needs one short-packet pad byte. */
    if((len%512)==0){b[len++]=0;txPad++;}
#ifdef NET653
    emitted653(ntx,b+30,size);
#endif
#ifdef NET667
    emitted667(ntx,b+30,size);
#endif
#ifdef NET660
    queued660(b+30,size);
#endif
#ifdef NET661
    queued661(ntx,b+30,size);
#endif
#ifdef NET662
    queued662(ntx,b+30,size);
#endif
#ifdef NET657
    if(size>=62 && b[30+12]==0x86 && b[30+13]==0xdd && b[30+14+6]==58 && b[30+14+40]==136) pair657_inc(P657_NaQueued);
#endif
    txlen[ntx++]=len;queued++;
    return ERR_OK;
}
/* Validate complete NCM NTB16 blocks before handing any datagram to lwIP.
   One USB transfer may carry multiple blocks and/or the 512-byte pad byte. */

static unsigned mdLabel(const u8_t *d,unsigned n,const char *lit){
    for(unsigned i=0;i<n;i++){
        unsigned c=d[i];
        if(c>='A'&&c<='Z')c+=32;
        if(!lit[i]||c!=(unsigned)lit[i])return 0;
    }
    return !lit[n];
}

static unsigned clReply;   /* count of _companion-link replies sent */
static unsigned clQuery;   /* received _companion-link queries */

#ifndef NET644
static unsigned clName(unsigned char *b,unsigned at,const char *n){
    /* dotted name with plain (uncompressed) labels */
    while(*n){
        const char *d=n; unsigned l=0;
        while(*n && *n!='.'){n++;l++;}
        if(!l || l>63 || at+1+l>1200)return 0;
        b[at++]=(unsigned char)l;
        for(unsigned i=0;i<l;i++)b[at++]=d[i];
        if(*n=='.')n++;
    }
    if(at+1>1200)return 0;
    b[at++]=0;
    return at;
}
static unsigned clPtr(unsigned char *b,unsigned at,const char *owner,const char *target,u32_t ttl){
    at=clName(b,at,owner); if(!at)return 0;
    b[at++]=0;b[at++]=12; b[at++]=0x80;b[at++]=1;
    unsigned flag=at; b[at++]=0;b[at++]=0;b[at++]=0;b[at++]=0;
    unsigned lp=at; at+=2;
    unsigned t=clName(b,at,target); if(!t)return 0;
    unsigned rl=t-lp-2;
    b[lp]=(unsigned char)(rl>>8); b[lp+1]=(unsigned char)rl;
    at=t;
    b[flag]=ttl>>24;b[flag+1]=ttl>>16;b[flag+2]=ttl>>8;b[flag+3]=ttl;
    return at;
}
static unsigned clSrv(unsigned char *b,unsigned at,const char *owner,const char *target,unsigned port){
    at=clName(b,at,owner); if(!at)return 0;
    b[at++]=0;b[at++]=33; b[at++]=0x80;b[at++]=1;
    b[at++]=0;b[at++]=0;b[at++]=0;b[at++]=120;
    unsigned lp=at; at+=2;
    b[at++]=0;b[at++]=0; b[at++]=0;b[at++]=0; b[at++]=(unsigned char)(port>>8);b[at++]=(unsigned char)port;
    unsigned t=clName(b,at,target); if(!t)return 0;
    unsigned rl=t-lp-2;
    b[lp]=(unsigned char)(rl>>8); b[lp+1]=(unsigned char)rl;
    return t;
}
static unsigned clTxtEntry(unsigned char *b,unsigned at,const char *s){
    unsigned l=0; while(s[l]) l++;
    if(at+1+l>1200) return 0;
    b[at++]=(unsigned char)l;
    for(unsigned i=0;i<l;i++) b[at++]=(unsigned char)s[i];
    return at;
}
static unsigned clTxt(unsigned char *b,unsigned at,const char *owner){
    at=clName(b,at,owner); if(!at)return 0;
    b[at++]=0;b[at++]=16; b[at++]=0x80;b[at++]=1;
    b[at++]=0;b[at++]=0;b[at++]=0;b[at++]=120;
    unsigned lp=at; at+=2;
    /* CompanionLink TXT hints: no secrets, static model-like values. */
    at=clTxtEntry(b,at,"rpMac=1");      if(!at) return 0;
    at=clTxtEntry(b,at,"rpVr=715.2");    if(!at) return 0;
    at=clTxtEntry(b,at,"rpMd=AppleTV14,1"); if(!at) return 0;
    at=clTxtEntry(b,at,"rpFl=0x36782");  if(!at) return 0;
    at=clTxtEntry(b,at,"rpHA=0");        if(!at) return 0;
    at=clTxtEntry(b,at,"rpHN=0");        if(!at) return 0;
    at=clTxtEntry(b,at,"rpBA=0");        if(!at) return 0;
    at=clTxtEntry(b,at,"rpAD=0");        if(!at) return 0;
    at=clTxtEntry(b,at,"rpHI=0");        if(!at) return 0;
    unsigned rl=at-lp-2;
    b[lp]=(unsigned char)(rl>>8); b[lp+1]=(unsigned char)rl;
    return at;
}
static unsigned clAaaa(unsigned char *b,unsigned at,const char *owner,const u8_t *ip6){
    at=clName(b,at,owner); if(!at)return 0;
    b[at++]=0;b[at++]=28; b[at++]=0x80;b[at++]=1;
    b[at++]=0;b[at++]=0;b[at++]=0;b[at++]=120;
    unsigned lp=at; at+=2;
    for(unsigned i=0;i<16;i++)b[at++]=ip6[i];
    unsigned rl=at-lp-2;
    b[lp]=(unsigned char)(rl>>8); b[lp+1]=(unsigned char)rl;
    return at;
}

static void cl633_reply(void){
    static unsigned char dns[1200];
    if(state!=1)return;
    const ip6_addr_t *l6=netif_ip6_addr(&iface,0);
    const u8_t *ip6=(const u8_t*)l6->addr;
    for(unsigned i=0;i<12;i++)dns[i]=0;
    dns[2]=0x84; dns[3]=0x00;
    unsigned at=12;
    at=clPtr(dns,at,"_companion-link._tcp.local","ceprobe._companion-link._tcp.local",120); if(!at)return;
    at=clSrv(dns,at,"ceprobe._companion-link._tcp.local","ceprobe.local",7000); if(!at)return;
    at=clTxt(dns,at,"ceprobe._companion-link._tcp.local"); if(!at)return;
    at=clAaaa(dns,at,"ceprobe.local",ip6); if(!at)return;
    dns[6]=0;dns[7]=(unsigned char)(at>12?0:0); /* set answer count below */
    {
        unsigned count=0, p=12;
        while(p+10<=at){ count++; /* skip name */
            while(p<at && dns[p]){ unsigned l=dns[p]; p+=1+l; }
            p+=1+10; /* zero + type(2)+class(2)+ttl4+rdlen2 = 10 after name */
            unsigned rl=(dns[p-2]<<8)|dns[p-1]; p+=rl;
        }
        dns[6]=(unsigned char)(count>>8); dns[7]=(unsigned char)count;
    }
    if(ntx>=TX633_CAP) return;
    {
        unsigned eth=14, ipl=40, udpl=8, total=eth+ipl+udpl+at;
        if(total>=1600 || 30+total>=sizeof tx[0]) return;
        u8_t *b=tx[ntx];
        memset(b,0,30);
        memcpy(b,"NCMH",4);put(b+4,12);put(b+6,seq633++);put(b+8,30+total);put(b+10,12);
        memcpy(b+12,"NCM0",4);put(b+16,16);put(b+20,30);put(b+22,total);
        u8_t *e=b+30;
        /* eth: dest all-nodes mDNS multicast 33:33:00:00:00:fb, src hw */
        e[0]=0x33;e[1]=0x33;e[5]=0xfb;
        memcpy(e+6,hardware,6);
        e[12]=0x86;e[13]=0xdd;
        u8_t *ip=e+14;
        ip[0]=0x60;
        unsigned pl=ipl-40+udpl+at;  /* u8 arg : payload length beyond 40 */
        ip[4]=(u8_t)(pl>>8); ip[5]=(u8_t)pl;
        ip[6]=17; ip[7]=255;
        memcpy(ip+8,ip6,16); memcpy(ip+24,ip6,16); /* src = local link-local; dst placeholder */
        /* dst: ff02::fb */
        { static const u8_t m6[16]={0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb}; memcpy(ip+24,m6,16); }
        u8_t *u=ip+40;
        u[0]=5353>>8;u[1]=5353&255; u[2]=5353>>8;u[3]=5353&255; u[4]=(8+at)>>8;u[5]=(8+at)&255; u[6]=0;u[7]=0;
        memcpy(u+8,dns,at);
        /* UDP/IPv6 checksum: compute over pseudo-header (src, dst, len, proto) + udp */
        {
            unsigned sum=0; unsigned n=8+at;
            for(unsigned j=0;j<16;j+=2) sum += ((unsigned)ip[8+j]<<8)|ip[9+j];
            for(unsigned j=0;j<16;j+=2) sum += ((unsigned)ip[24+j]<<8)|ip[25+j];
            sum += (n>>16)+(n&0xffff); sum += 17;
            u[6]=0;u[7]=0;
            for(unsigned j=0;j<n;j+=2){ unsigned v=((unsigned)u[j]<<8)| (j+1<n?u[j+1]:0); sum+=v; }
            while(sum>>16) sum=(sum&0xffff)+(sum>>16);
            sum = ~sum & 0xffff;
            u[6]=(u8_t)(sum>>8); u[7]=(u8_t)sum;
        }
        if((30+total)%512==0) b[30+total++]=0, txPad++;
        txlen[ntx++]=30+total;
        clReply++;queued++;
    }
}
#endif

/* 6.39: send one solicited NS to the peer's link-local address we saw.
   Uses the same direct tx queue NCM framing as cl633_reply(). */
#if !defined(NET660) || defined(NET669)
static void ns639_send(void){
    if(ntx>=TX633_CAP || state!=1) return;
    const u8_t *my6=(const u8_t*)netif_ip6_addr(&iface,0)->addr;
    unsigned eth=14, ipl=40, icmpl=32, total=eth+ipl+icmpl;
    if(total>=1600 || 30+total>=sizeof tx[0]) return;
    u8_t *b=tx[ntx];
#if defined(NET641) || defined(NET642)
    memset(b,0,30+total);
#else
    memset(b,0,30);
#endif
    memcpy(b,"NCMH",4);put(b+4,12);put(b+6,seq633++);put(b+8,30+total);put(b+10,12);
    memcpy(b+12,"NCM0",4);put(b+16,16);put(b+20,30);put(b+22,total);
    u8_t *e=b+30;
    e[0]=0x33; e[1]=0x33; e[2]=0xff;
    e[3]=phone6[13]; e[4]=phone6[14]; e[5]=phone6[15];
    memcpy(e+6,hardware,6);
    e[12]=0x86; e[13]=0xdd;
    u8_t *ip=e+14;
    ip[0]=0x60;
    ip[4]=0; ip[5]=(u8_t)icmpl;
    ip[6]=58; ip[7]=255;
    memcpy(ip+8,my6,16);
    /* dst = ff02::1:ffXX:XXXX for phone6 */
    ip[24]=0xff; ip[25]=0x02;
    ip[34]=0x00; ip[35]=0x01; ip[36]=0xff;
    ip[37]=phone6[13]; ip[38]=phone6[14]; ip[39]=phone6[15];
    u8_t *icmp=ip+40;
    icmp[0]=135; icmp[1]=0; icmp[2]=0; icmp[3]=0;
    icmp[4]=0; icmp[5]=0; icmp[6]=0; icmp[7]=0;
    memcpy(icmp+8,phone6,16);
    icmp[24]=1; icmp[25]=1;
    memcpy(icmp+26,hardware,6);
    {
        unsigned sum=0;
        for(unsigned i=0;i<16;i+=2) sum += ((unsigned)ip[8+i]<<8)|ip[9+i];
        for(unsigned i=0;i<16;i+=2) sum += ((unsigned)ip[24+i]<<8)|ip[25+i];
        sum += (icmpl>>16) + (icmpl&0xffff);
        sum += 58;
        for(unsigned i=0;i<icmpl;i+=2) sum += ((unsigned)icmp[i]<<8) | (i+1<icmpl?icmp[i+1]:0);
        while(sum>>16) sum=(sum&0xffff)+(sum>>16);
        sum = (~sum) & 0xffff;
        icmp[2]=(u8_t)(sum>>8); icmp[3]=(u8_t)sum;
    }
    if((30+total)%512==0) b[30+total++]=0, txPad++;
    txlen[ntx++]=30+total;
    queued++; nsSent++;
}
#endif
static void md633(const u8_t *q,unsigned n){
    if(n<12)return;
    unsigned flags=((unsigned)q[2]<<8)|q[3];
    unsigned isResp=flags&0x8000;
    unsigned qd=((unsigned)q[4]<<8)|q[5];
    if(isResp)mdReply++; else mdQuery++;
    if(isResp)return;
    unsigned at=12;
    for(unsigned k=0;k<qd && k<8;k++){
        unsigned kind=0,labels=0,lab0=0;
        while(at<n&&q[at]){
            unsigned l=q[at];
            if(l&0xc0)break;
            at++;
            if(l>63||at+l>n)return;
            if(!labels){lab0=l;}
            labels++;
            if(mdLabel(q+at,l,"_airplay"))kind|=1;
            if(mdLabel(q+at,l,"_raop"))kind|=2;
            if(mdLabel(q+at,l,"_services"))kind|=4;
            if(mdLabel(q+at,l,"_dns-sd"))kind|=4;
            if(mdLabel(q+at,l,"_companion-link"))kind|=8;
            if(mdLabel(q+at,l,"_carplay-ctrl"))kind|=16;
            if(mdLabel(q+at,l,"_carplay"))kind|=32;
            if(mdLabel(q+at,l,"_remoted"))kind|=64;
            if(mdLabel(q+at,l,"_apple-mobdev2"))kind|=128;
            at+=l;
        }
        if(at>=n||!q[at]){at++;}else return;
        if(at+4>n)return;
        at+=4;
        if(kind&1)mdQAirplay++;
        else if(kind&2)mdQRaop++;
        else if(kind&4)mdQSvc++;
#ifdef NET644
        else if(kind&8){mdQCompanion++; clQuery++;}
#else
        else if(kind&8){mdQCompanion++; clQuery++; if(clReply<3) cl633_reply();}
#endif
        else if(kind&16)mdQCtrl++;
        else if(kind&32)mdQCarplay++;
        else if(kind&64)mdQRemoted++;
        else if(kind&128)mdQMobdev++;
        else {
            mdQOther++;
            if(mdOLabLen<lab0)mdOLabLen=lab0;
            if(labels>mdOLabCnt)mdOLabCnt=labels;
            /* first char of first label, class only */
            unsigned fc = 12;
            if(lab0 && 12< n) fc = q[12];
            if(fc=='_') mdOUnderscore++;
            else if((fc>='a'&&fc<='z')||(fc>='A'&&fc<='Z')) mdOAlpha++;
            else mdOOtherChar++;
        }
    }
}
#ifdef NET680
static int feed_deliver_frames(const u8_t *b,const unsigned *ats,const unsigned *lens,unsigned count){
        for(unsigned i=0;i<count;i++){
            unsigned at=ats[i],len=lens[i];
#ifdef NET661
            unsigned wasAcc661=accepted;
#endif
#ifdef NET654
            Input654 event654;
            event654.slots=0;
#endif
#ifdef NET682
            unsigned scr682_dir=N682_DIR_NONE,scr682_delta=0,scr682_pay=0,scr682_flags=0;
            unsigned scr682_before=st670[P670_ScrRxBytes];
#endif
            if(!(b[at+12]==0x86 && b[at+13]==0xdd)) {
                frNonIP++;
#ifdef NET648
                if(accepted) n648PostAccNonIP++;
#endif
#ifdef NET661
                nonip661(((unsigned)b[at+12]<<8)|b[at+13]);
#endif
#ifdef NET662
                nonip662();
#endif
#ifdef NET647
                {
                    unsigned eth=((unsigned)b[at+12]<<8)|b[at+13];
                    if(!n647FirstEth) n647FirstEth=eth;
#ifdef NET660
                    if(eth==0x0806){
                        if(!n647Arp) link660[L660_ArpMs]=now652();
                        if(!syn7000) link660[L660_PreSynArp]++;
                    }else if(eth==0x0800){
                        if(!n647Ipv4) link660[L660_V4Ms]=now652();
                        if(!syn7000) link660[L660_PreSynV4]++;
                    }
#endif
                    if(eth==0x0806) n647Arp++;
                    else if(eth==0x0800) {
                        n647Ipv4++;
                        if(len>=34) {
                            const u8_t *v4=b+at+14;
                            unsigned ihl=(v4[0]&0x0f)*4u;
                            if((v4[0]>>4)==4 && ihl>=20 && 14+ihl<=len) {
                                unsigned p4=v4[9];
                                if(p4==1) n647V4Icmp++;
                                else if(p4==17) {
                                    n647V4Udp++;
                                    if(14+ihl+4<=len) {
                                        unsigned sp=((unsigned)v4[ihl]<<8)|v4[ihl+1];
                                        unsigned dp=((unsigned)v4[ihl+2]<<8)|v4[ihl+3];
                                        if(sp==67||sp==68||dp==67||dp==68) {
#ifdef NET660
                                            if(!n647V4Dhcp) link660[L660_DhcpMs]=now652();
                                            if(!syn7000) link660[L660_PreSynDhcp]++;
#endif
                                            n647V4Dhcp++;
                                        }
                                        if(sp==5353||dp==5353) n647V4Mdns++;
                                    }
                                } else if(p4==6) {
                                    n647V4Tcp++;
                                    if(14+ihl+20<=len) {
                                        const u8_t *t4=v4+ihl;
                                        unsigned th4=(t4[12]>>4)*4u;
                                        if(th4>=20 && 14+ihl+th4<=len && (t4[13]&0x17)==2) {
                                            n647V4Syn++;
                                            if((((unsigned)t4[2]<<8)|t4[3])==7000) n647V4Syn7000++;
                                        }
                                    }
                                }
                            }
                        }
                    } else n647OtherEth++;
                }
#endif
                continue;
            }
            else {
                frIPv6++;
#ifdef NET648
                if(accepted) n648PostAccV6++;
#endif
#ifdef NET661
                v6seen661();
#endif
                const u8_t *ip=b+at+14;
                if(len<54 || (ip[0]>>4)!=6){
#ifdef NET661
                    drop661(1u);
#endif
                    frExtBad++;continue;
                }
                unsigned plen=((unsigned)ip[4]<<8)|ip[5];
                if(plen>len-54){
#ifdef NET661
                    drop661(2u);
#endif
                    frExtBad++;continue;
                }
                if(!phoneSeen && plen>=8 && ip[8]==0xfe && (ip[9]&0xc0)==0x80 &&
                   memcmp(ip+8,netif_ip6_addr(&iface,0)->addr,16)){
                    memcpy(phone6,ip+8,16);
                    phoneSeen=1;
                    ns639_send();
                }
#ifdef NET650
                if(plen>=8 && ip[8]==0xfe && (ip[9]&0xc0)==0x80 &&
                   memcmp(ip+8,netif_ip6_addr(&iface,0)->addr,16)){
                    nd650_seed(ip+8, b+at+6);
                }
#endif
                unsigned pos=40,end=40+plen,proto=ip[6],nh=proto;
#ifdef NET640
                if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstAny++;
#endif
                if(proto==17) frUDP++;
                else if(proto==6) frTCP++;
                else if(proto==58) frICMP6++;
                else {
                    frOther++; frOtherNHLast=proto;
                    if(proto==0) frOtherNHHop++;
                    else if(proto==60) frOtherNHOpt++;
                    else if(proto==44) frOtherNHFrag++;
                    else frOtherNHOther++;
                    unsigned steps=0,ok=1;
                    while(nh==0 || nh==60 || nh==43 || nh==44) {
                        if(steps==4){unclassified++;ok=0;break;}
                        if(end-pos<8){frExtBad++;ok=0;break;}
                        unsigned span=nh==44 ? 8 : 8u*(1u+ip[pos+1]);
                        if(span>end-pos){frExtBad++;ok=0;break;}
                        if(nh==44){
                            unsigned frag=((unsigned)ip[pos+2]<<8)|ip[pos+3];
                            if(frag&0xfff8){nonFirst++;ok=0;break;}
#ifdef NET648
                            if(!n648FragProto) n648FragProto=ip[pos];
#endif
                            if(frag&1){fragHead++;ok=0;break;}
                        }
                        nh=ip[pos];pos+=span;steps++;
                    }
                    if(steps)frExtWalked++;
                    if(!ok)nh=256;
                    else if(nh==17)frExtUDP++;
                    else if(nh==6)frExtTCP++;
                    else if(nh==58)frExtICMP6++;
                    else frExtOther++;
                }
#ifdef NET660
                input660(ip,nh,ip+pos,end-pos);
#endif
#ifdef NET661
                beforeInput661(b+at,ip,pos,nh,ip+pos,end-pos,count);
#endif
#ifdef NET663
                beforeInput663(ip,pos,nh,end-pos,proto,wasAcc661);
#endif
#ifdef NET662
                beforeInput662(b+at,ip,pos,nh,ip+pos,end-pos);
#endif
#ifdef NET640
                if(nh==17 && end-pos>=8 && !memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstUDP++;
#endif
                if(proto==17 && plen>=8 && (((unsigned)ip[40]<<8)|ip[41])==5353){
                    frMDNS++;
                    md633(ip+48,plen-8);
                }
                if(nh==58 && end-pos>=8){
#ifdef NET640
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstICMP6++;
#endif
                    unsigned kind=ip[pos];
                    if(kind==130||kind==131||kind==132||kind==143)frMLD++;
                    else if(kind==133)frRS++;
                    else if(kind==134)frRA++;
                    else if(kind==135){
                        frNS++;
#ifdef NET657
                        u8_t src_nz=0;
                        for(unsigned si=0;si<16;si++) src_nz|=ip[8+si];
                        if(!src_nz) pair657_inc(P657_NsDad);
                        else if(end-pos>=24 && !memcmp(ip+pos+8,netif_ip6_addr(&iface,0)->addr,16)) pair657_inc(P657_NsForUs);
                        else pair657_inc(P657_NsOther);
#endif
                    }
                    else if(kind==136){frNA++; if(phoneSeen && end-pos>=24 &&
                        !memcmp(ip+pos+8,phone6,16)) naMatch++;}
                }
#ifdef NET652
                if(nh==6) segment652(ip,ip+pos,end-pos,accepted!=0);
#ifdef NET654
                if(nh==6) before654(&event654,ip,ip+pos,end-pos);
#endif
#endif
                if(nh==6 && end-pos>=20){
                    const u8_t *tcp=ip+pos;
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16) &&
                       (((unsigned)tcp[2]<<8)|tcp[3])==7000 &&
                       (tcp[13]&5u) && !ctrlFinRstAt680 && !st670[P670_Setup1Seen]){
                        ctrlFinRstAt680=clock_ms?clock_ms:1u;
                    }
#ifdef NET682
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16) &&
                       (((unsigned)tcp[2]<<8)|tcp[3])==7003u) {
                        unsigned th82=(tcp[12]>>4)*4u;
                        if(th82>=20u && th82<end-pos) {
                            u32_t seq82=((u32_t)tcp[4]<<24)|((u32_t)tcp[5]<<16)|((u32_t)tcp[6]<<8)|(u32_t)tcp[7];
                            scr682_pay=(end-pos)-th82;
                            scr682_flags=tcp[13];
                            d682[N682_ScrSegTotal]++;
                            if(!scrPcb680 || scrPcb680->state!=ESTABLISHED) {
                                d682[N682_ScrSegNoPcb]++;
                                scr682_dir=N682_DIR_NOPCB;
                            } else {
                                u32_t rn=scrPcb680->rcv_nxt;
                                if(TCP_SEQ_LEQ(seq82+(u32_t)scr682_pay, rn)) {
                                    d682[N682_ScrSegBehind]++;
                                    scr682_dir=N682_DIR_BEHIND;
                                    scr682_delta=(unsigned)(rn-seq82);
                                } else if(TCP_SEQ_GT(seq82, rn)) {
                                    d682[N682_ScrSegAhead]++;
                                    scr682_dir=N682_DIR_AHEAD;
                                    scr682_delta=(unsigned)(seq82-rn);
                                } else {
                                    d682[N682_ScrSegInOrder]++;
                                    scr682_dir=N682_DIR_INORDER_DRP;
                                    scr682_delta=(unsigned)(rn-seq82);
                                }
                            }
                        }
                    }
#endif
#ifdef NET640
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) {
                        dstTCP++;
                        if((((unsigned)tcp[2]<<8)|tcp[3])==7000) {
                            dst7000++;
#ifdef NET657
                            if(pair655_stats()[V655_PvM4Sent]) pair657_inc(P657_PostM4Rx);
#endif
#ifdef NET648
                            n648TcpFlags|=tcp[13];
                            unsigned th8=(tcp[12]>>4)*4u;
                            if(th8>=20 && th8<=end-pos) {
                                unsigned pay=(end-pos)-th8;
                                if(pay>n648TcpMaxPay) n648TcpMaxPay=pay;
                            }
#endif
                        }
                    }
#endif
                    unsigned th=(tcp[12]>>4)*4u;
                    if(th>=20 && th<=end-pos && (tcp[13]&0x17)==2){
                        if(memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16))otherAddr++;
                        else if((((unsigned)tcp[2]<<8)|tcp[3])!=7000)otherPort++;
                        else syn7000++;
                    }
                }
            }
            struct pbuf *p=pbuf_alloc(PBUF_RAW,len,PBUF_POOL);
            if(!p){
#ifdef NET654
                after654(&event654,2);
#endif
#ifdef NET661
                afterInput661(0,0,wasAcc661);
#endif
#ifdef NET662
                afterInput662(0);
#endif
                return -6;
            }
#ifdef NET661
            if(pbuf_take(p,b+at,len)!=ERR_OK){
#ifdef NET654
                after654(&event654,2);
#endif
                afterInput661(0,0,wasAcc661);
#ifdef NET662
                afterInput662(0);
#endif
                pbuf_free(p);return -7;
            }
            if(iface.input(p,&iface)!=ERR_OK){
#ifdef NET682
                if(scr682_dir) d682[N682_ScrInputErr]++;
#endif
#ifdef NET654
                after654(&event654,2);
#endif
                afterInput661(1,0,wasAcc661);
#ifdef NET662
                afterInput662(0);
#endif
                pbuf_free(p);return -7;
            }
#ifdef NET682
            if(scr682_dir) {
                if(scrPcb680 && scrPcb680->ooseq) d682[N682_ScrOoseqHit]++;
                if(st670[P670_ScrRxBytes]==scr682_before) {
                    if(scr682_dir==N682_DIR_INORDER_DRP) d682[N682_ScrInOrderDrop]++;
                    if(!d682[N682_ScrFirstStallMs]) d682[N682_ScrFirstStallMs]=clock_ms?clock_ms:1u;
                    d682[N682_ScrLastStallMs]=clock_ms?clock_ms:1u;
                    d682[N682_ScrLastDelta]=scr682_delta;
                    d682[N682_ScrLastInfo]=(scr682_dir<<24)|((scr682_flags&0xffu)<<16)|(scr682_pay&0xffffu);
                }
            }
#endif
            afterInput661(1,1,wasAcc661);
#ifdef NET663
            afterInput663();
#endif
#ifdef NET662
            afterInput662(1);
            tick662();
#endif
#else
            if(pbuf_take(p,b+at,len)!=ERR_OK || iface.input(p,&iface)!=ERR_OK){
#ifdef NET654
                after654(&event654,2);
#endif
                pbuf_free(p);return -7;
            }
#endif
#ifdef NET654
            after654(&event654,1);
#endif
#ifdef NET652
            if(tcp_active_pcbs || d652[D652_LastStateMask]) states652();
#endif
        }
        return 0;
}

static void tail_sample680(const u8_t *buf,unsigned n){
#ifdef NET683
    int is_max683 = (n > rxTailMax);
    tail_scan683(buf, n, is_max683);
#endif
    if(n>rxTailMax){
        rxTailMax=n;
#ifdef NET682
        d682[N682_NcmMaxTailUsb]=curUsbCount682;
        d682[N682_NcmMaxTailPrev]=curPrevNtb682;
        d682[N682_NcmMaxTailKind]=tail_kind682(buf,n);
#endif
    }
    for(unsigned t=0;t<n;t++) if(buf[t]) rxTailNZ++;
    if(tailSamples<8){
        tailSamples++;
        unsigned run=0;
        for(unsigned t=0;t<n;t++){
            if(!buf[t]){tailZero++;if(++run>tailMaxRunZero)tailMaxRunZero=run;}
            else run=0;
            if(buf[t]>=0x20 && buf[t]<=0x7e) tailPrint++;
            else if(buf[t]) tailNonAscii++;
        }
    }
}

/* Streaming cross-transfer NTB16 reassembler modeled on nbt-android-auto cp_ncm.c:248-308
   and DiPlay NcmUsbBridge.kt:260-352. Holds split NTBs and optional 512-byte pad across
   USB IN completions, tolerates early {0,0} NDP16 terminators and NCM0/NCM1, and resyncs
   cleanly on damaged bytes without killing pump633(). */
static int feed680(unsigned id,unsigned size){
    if(state!=1 || id!=4 || size>sizeof rx) return -1;
    if(size==0) return 0;
    if(size>sizeof rxStream680) return -1;
#ifdef NET682
    curUsbCount682=size;
    curPrevNtb682=0;
    if(size>d682[N682_NcmMaxUsbBytes]) d682[N682_NcmMaxUsbBytes]=size;
#endif
    if(size>sizeof rxStream680-rxStreamLen680){
        tail_sample680(rxStream680,rxStreamLen680);
        rxStreamLen680=0;
        rxOptPad680=0;
        d680[N680_Resyncs]++;
#ifdef NET682
        d682[N682_NcmDropOverflow]++;
#endif
    }
    memcpy(rxStream680+rxStreamLen680,rx,size);
    rxStreamLen680+=size;

    unsigned blocks=0;
    while(rxStreamLen680>0){
        if(rxOptPad680){
            rxOptPad680=0;
            if(rxStream680[0]==0u){
                rxPad++;
                rxStreamLen680--;
                if(rxStreamLen680) memmove(rxStream680,rxStream680+1,rxStreamLen680);
                continue;
            }
        }
        if(rxStreamLen680<12u){
            d680[N680_SplitWaits]++;
            break;
        }
        if(memcmp(rxStream680,"NCMH",4)!=0){
            unsigned found=0;
            for(unsigned scan=1;scan+12u<=rxStreamLen680;scan++){
                if(!memcmp(rxStream680+scan,"NCMH",4)){
                    unsigned hl=le(rxStream680+scan+4),nt=le(rxStream680+scan+8),nh=le(rxStream680+scan+10);
                    if(hl==12u && nt>=28u && nt<=sizeof rxStream680 && nh>=12u && !(nh&3u) && nh+16u<=nt){
                        found=scan;
                        break;
                    }
                }
            }
            if(!found){
                unsigned drop=rxStreamLen680>11u?rxStreamLen680-11u:0u;
                if(drop){
                    tail_sample680(rxStream680,drop);
                    d680[N680_Resyncs]++;
#ifdef NET682
                    d682[N682_NcmDropNoNcmh]++;
#endif
                    rxStreamLen680-=drop;
                    memmove(rxStream680,rxStream680+drop,rxStreamLen680);
                }
                break;
            }
            tail_sample680(rxStream680,found);
            d680[N680_Resyncs]++;
#ifdef NET682
            d682[N682_NcmDropFound]++;
#endif
            rxStreamLen680-=found;
            memmove(rxStream680,rxStream680+found,rxStreamLen680);
            continue;
        }
        const u8_t *b=rxStream680;
        unsigned hl=le(b+4),total=le(b+8),nd=le(b+10);
        if(hl!=12u || total<28u || total>sizeof rxStream680 || nd<12u || (nd&3u) || nd+16u>total){
            tail_sample680(rxStream680,1u);
            d680[N680_Resyncs]++;
#ifdef NET682
            d682[N682_NcmDropBadHdr]++;
#endif
            rxStreamLen680--;
            if(rxStreamLen680) memmove(rxStream680,rxStream680+1,rxStreamLen680);
            continue;
        }
        if(rxStreamLen680<total){
            d680[N680_SplitWaits]++;
            break;
        }
        unsigned ats[64],lens[64],count=0,hops=0;
        unsigned nro[16],nrl[16],nr=0,bad=0;
#ifdef NET682
        unsigned badMask682=0;
#endif
        while(nd){
            if(++hops>16u || nd<12u || (nd&3u) || nd+16u>total){bad=1;
#ifdef NET682
                badMask682|=N682_BAD_HOPS_ND;
#endif
                break;}
            if(memcmp(b+nd,"NCM0",4)!=0 && memcmp(b+nd,"NCM1",4)!=0){bad=1;
#ifdef NET682
                badMask682|=N682_BAD_NDP_SIG;
#endif
                break;}
            unsigned bytes=le(b+nd+4);
            if(bytes<16u || (bytes&3u) || nd+bytes>total){bad=1;
#ifdef NET682
                badMask682|=N682_BAD_NDP_LEN;
#endif
                break;}
            for(unsigned k=0;k<nr;k++){
                if(nd<nro[k]+nrl[k] && nd+bytes>nro[k]){bad=1;
#ifdef NET682
                    badMask682|=N682_BAD_NDP_OVLP;
#endif
                    break;}
            }
            if(bad || nr>=16u){bad=1;
#ifdef NET682
                if(nr>=16u) badMask682|=N682_BAD_HOPS_ND;
#endif
                break;}
            nro[nr]=nd;nrl[nr]=bytes;nr++;
            for(unsigned i=8;i+4u<=bytes-4u;i+=4u){
                unsigned at=le(b+nd+i),len=le(b+nd+i+2);
                if(len>maxFrame) maxFrame=len;
                if(!at && !len){
                    if(i+4u<bytes-4u) d680[N680_NdpEarly]++;
                    break;
                }
                if(at<12u || len<14u || len>2048u || at+len>total){bad=1;
#ifdef NET682
                    badMask682|=N682_BAD_DG_RANGE;
#endif
                    break;}
                if(count>=64u){bad=1;
#ifdef NET682
                    badMask682|=N682_BAD_DG_COUNT;
#endif
                    break;}
                ats[count]=at;lens[count]=len;count++;
            }
            if(bad) break;
            unsigned next=le(b+nd+6);
            if(next && (next<nd+bytes || next>=total)){bad=1;
#ifdef NET682
                badMask682|=N682_BAD_NEXT_PTR;
#endif
                break;}
            nd=next;
        }
        if(!bad && count>0){
            for(unsigned i=0;i<count && !bad;i++){
                unsigned at=ats[i],len=lens[i];
                for(unsigned k=0;k<nr;k++){
                    if(at<nro[k]+nrl[k] && at+len>nro[k]){bad=1;
#ifdef NET682
                        badMask682|=N682_BAD_DG_OVLP;
#endif
                        break;}
                }
                for(unsigned j=0;j<i && !bad;j++){
                    if(at<ats[j]+lens[j] && at+len>ats[j]){bad=1;
#ifdef NET682
                        badMask682|=N682_BAD_DG_OVLP;
#endif
                        break;}
                }
            }
        }
        if(bad){
            tail_sample680(b,total);
            d680[N680_Resyncs]++;
#ifdef NET682
            d682[N682_NcmDropBadNtb]++;
            d682[N682_NcmBadMask]|=badMask682;
#endif
            rxStreamLen680-=total;
            if(rxStreamLen680) memmove(rxStream680,rxStream680+total,rxStreamLen680);
            continue;
        }
        int drc=0;
        if(count>0) drc=feed_deliver_frames(b,ats,lens,count);
        rxBlocks++;blocks++;
        d680[N680_ReasmBlocks]++;
#ifdef NET682
        curPrevNtb682=total;
#endif
#ifdef NET648
        if(accepted) n648PostAccBlocks++;
#endif
        unsigned used=total;
        if((total%512u)==0u){
            if(rxStreamLen680>total){
                if(rxStream680[total]==0u){used=total+1u;rxPad++;}
            }else{
                rxOptPad680=1u;
            }
        }
        rxStreamLen680-=used;
        if(rxStreamLen680) memmove(rxStream680,rxStream680+used,rxStreamLen680);
        if(drc) return drc;
    }
    if(blocks>1) rxMulti++;
#ifdef NET640
    nd640_sample();
#endif
    return 0;
}
#endif

static int feed(unsigned id,unsigned size){
#ifdef NET680
    return feed680(id,size);
#endif
#ifdef NET644
    if(state!=1 || id!=4 || size<28 || size>sizeof rx)return -1;
#else
    if(state!=1 || id!=5 || size<28 || size>sizeof rx)return -1;
#endif
    unsigned off=0,blocks=0;
    while(off<size){
        if(size-off<28){
            if(!blocks)return -1;
            if(size-off>rxTailMax)rxTailMax=size-off;
            for(unsigned t=off;t<size;t++)if(rx[t])rxTailNZ++;
            break;
        }
        const u8_t *b=rx+off;
        if(memcmp(b,"NCMH",4)){
            if(!blocks)return -1;
            /* A valid block was decoded. The rest of the USB transfer is
               padding or unknown bytes; search it for another NCMH block
               instead of discarding real datagrams behind trailing bytes. */
            unsigned scan=off+1,found=0;
            while(scan+28<=size){
                if(!memcmp(rx+scan,"NCMH",4)){
                    unsigned nt=le(rx+scan+8),nh=le(rx+scan+10);
                    if(le(rx+scan+4)==12 && nt>=28 && nt<=size-scan &&
                       nh>=12 && !(nh&3) && nh+16<=nt){found=scan;break;}
                }
                scan++;
            }
            if(!found){
                if(size-off>rxTailMax)rxTailMax=size-off;
                for(unsigned t=off;t<size;t++)if(rx[t])rxTailNZ++;
                if(tailSamples<8){
                    tailSamples++;
                    unsigned run=0;
                    for(unsigned t=off;t<size;t++){
                        if(!rx[t]){tailZero++;if(++run>tailMaxRunZero)tailMaxRunZero=run;}
                        else run=0;
                        if(rx[t]>=0x20 && rx[t]<=0x7e)tailPrint++;
                        else if(rx[t])tailNonAscii++;
                    }
                }
                break;
            }
            if(found-off>rxTailMax)rxTailMax=found-off;
            for(unsigned t=off;t<found;t++)if(rx[t])rxTailNZ++;
            off=found;
            continue;
        }
        if(le(b+4)!=12)return -1;
        unsigned total=le(b+8);
        if(total<28 || total>size-off)return -1;
        unsigned nd=le(b+10);
        if(nd<12 || (nd&3) || nd+16>total)return -2;
        unsigned ats[64],lens[64],count=0,hops=0;
        unsigned nro[16],nrl[16],nr=0;
        while(nd){
            if(++hops>16 || nd<12 || (nd&3) || nd+16>total)return -2;
            if(memcmp(b+nd,"NCM0",4))return -2;
            unsigned bytes=le(b+nd+4);
            if(bytes<16 || (bytes&3) || nd+bytes>total)return -3;
            if(le(b+nd+bytes-4) || le(b+nd+bytes-2))return -3;
            for(unsigned k=0;k<nr;k++){
                if(nd<nro[k]+nrl[k] && nd+bytes>nro[k])return -2;
            }
            if(nr>=16)return -2;
            nro[nr]=nd;nrl[nr]=bytes;nr++;
            for(unsigned i=8;i+4<=bytes-4;i+=4){
                unsigned at=le(b+nd+i),len=le(b+nd+i+2);
                if(len>maxFrame)maxFrame=len;
                if(!at && !len)return -3;
                if(at<12 || (at&1) || len<14 || len>2048 || at+len>total)return -4;
                if(count>=64)return -4;
                ats[count]=at;lens[count]=len;count++;
            }
            unsigned next=le(b+nd+6);
            if(next && (next<nd+bytes || next>=total))return -2;
            nd=next;
        }
        if(!count)return -3;
        for(unsigned i=0;i<count;i++){
            unsigned at=ats[i],len=lens[i];
            for(unsigned k=0;k<nr;k++){
                if(at<nro[k]+nrl[k] && at+len>nro[k])return -4;
            }
            for(unsigned j=0;j<i;j++){
                if(at<ats[j]+lens[j] && at+len>ats[j])return -5;
            }
        }
        for(unsigned i=0;i<count;i++){
            unsigned at=ats[i],len=lens[i];
#ifdef NET661
            unsigned wasAcc661=accepted;
#endif
#ifdef NET654
            Input654 event654;
            event654.slots=0;
#endif
            if(!(b[at+12]==0x86 && b[at+13]==0xdd)) {
                frNonIP++;
#ifdef NET648
                if(accepted) n648PostAccNonIP++;
#endif
#ifdef NET661
                nonip661(((unsigned)b[at+12]<<8)|b[at+13]);
#endif
#ifdef NET662
                nonip662();
#endif
#ifdef NET647
                {
                    unsigned eth=((unsigned)b[at+12]<<8)|b[at+13];
                    if(!n647FirstEth) n647FirstEth=eth;
#ifdef NET660
                    if(eth==0x0806){
                        if(!n647Arp) link660[L660_ArpMs]=now652();
                        if(!syn7000) link660[L660_PreSynArp]++;
                    }else if(eth==0x0800){
                        if(!n647Ipv4) link660[L660_V4Ms]=now652();
                        if(!syn7000) link660[L660_PreSynV4]++;
                    }
#endif
                    if(eth==0x0806) n647Arp++;
                    else if(eth==0x0800) {
                        n647Ipv4++;
                        if(len>=34) {
                            const u8_t *v4=b+at+14;
                            unsigned ihl=(v4[0]&0x0f)*4u;
                            if((v4[0]>>4)==4 && ihl>=20 && 14+ihl<=len) {
                                unsigned p4=v4[9];
                                if(p4==1) n647V4Icmp++;
                                else if(p4==17) {
                                    n647V4Udp++;
                                    if(14+ihl+4<=len) {
                                        unsigned sp=((unsigned)v4[ihl]<<8)|v4[ihl+1];
                                        unsigned dp=((unsigned)v4[ihl+2]<<8)|v4[ihl+3];
                                        if(sp==67||sp==68||dp==67||dp==68) {
#ifdef NET660
                                            if(!n647V4Dhcp) link660[L660_DhcpMs]=now652();
                                            if(!syn7000) link660[L660_PreSynDhcp]++;
#endif
                                            n647V4Dhcp++;
                                        }
                                        if(sp==5353||dp==5353) n647V4Mdns++;
                                    }
                                } else if(p4==6) {
                                    n647V4Tcp++;
                                    if(14+ihl+20<=len) {
                                        const u8_t *t4=v4+ihl;
                                        unsigned th4=(t4[12]>>4)*4u;
                                        if(th4>=20 && 14+ihl+th4<=len && (t4[13]&0x17)==2) {
                                            n647V4Syn++;
                                            if((((unsigned)t4[2]<<8)|t4[3])==7000) n647V4Syn7000++;
                                        }
                                    }
                                }
                            }
                        }
                    } else n647OtherEth++;
                }
#endif
                continue;
            }
            else {
                frIPv6++;
#ifdef NET648
                if(accepted) n648PostAccV6++;
#endif
#ifdef NET661
                v6seen661();
#endif
                const u8_t *ip=b+at+14;
                if(len<54 || (ip[0]>>4)!=6){
#ifdef NET661
                    drop661(1u);
#endif
                    frExtBad++;continue;
                }
                unsigned plen=((unsigned)ip[4]<<8)|ip[5];
                if(plen>len-54){
#ifdef NET661
                    drop661(2u);
#endif
                    frExtBad++;continue;
                }
                if(!phoneSeen && plen>=8 && ip[8]==0xfe && (ip[9]&0xc0)==0x80 &&
                   memcmp(ip+8,netif_ip6_addr(&iface,0)->addr,16)){
                    memcpy(phone6,ip+8,16);
                    phoneSeen=1;
#if defined(NET660) && !defined(NET669)
                    /* Stop only the extra first-source probe. The normal lwIP ND
                     * path, solicited NA and the 6.50 cache update remain live. */
                    link660[L660_Skip]++;
#else
                    ns639_send();
#endif
                }
#ifdef NET650
                if(plen>=8 && ip[8]==0xfe && (ip[9]&0xc0)==0x80 &&
                   memcmp(ip+8,netif_ip6_addr(&iface,0)->addr,16)){
                    nd650_seed(ip+8, b+at+6);
                }
#endif
                unsigned pos=40,end=40+plen,proto=ip[6],nh=proto;
#ifdef NET640
                if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstAny++;
#endif
                if(proto==17) frUDP++;
                else if(proto==6) frTCP++;
                else if(proto==58) frICMP6++;
                else {
                    frOther++; frOtherNHLast=proto;
                    if(proto==0) frOtherNHHop++;
                    else if(proto==60) frOtherNHOpt++;
                    else if(proto==44) frOtherNHFrag++;
                    else frOtherNHOther++;
                    unsigned steps=0,ok=1;
                    while(nh==0 || nh==60 || nh==43 || nh==44) {
                        if(steps==4){unclassified++;ok=0;break;}
                        if(end-pos<8){frExtBad++;ok=0;break;}
                        unsigned span=nh==44 ? 8 : 8u*(1u+ip[pos+1]);
                        if(span>end-pos){frExtBad++;ok=0;break;}
                        if(nh==44){
                            unsigned frag=((unsigned)ip[pos+2]<<8)|ip[pos+3];
                            if(frag&0xfff8){nonFirst++;ok=0;break;}
#ifdef NET648
                            if(!n648FragProto) n648FragProto=ip[pos];
#endif
                            if(frag&1){fragHead++;ok=0;break;}
                        }
                        nh=ip[pos];pos+=span;steps++;
                    }
                    if(steps)frExtWalked++;
                    if(!ok)nh=256;
                    else if(nh==17)frExtUDP++;
                    else if(nh==6)frExtTCP++;
                    else if(nh==58)frExtICMP6++;
                    else frExtOther++;
                }
#ifdef NET660
                input660(ip,nh,ip+pos,end-pos);
#endif
#ifdef NET661
                beforeInput661(b+at,ip,pos,nh,ip+pos,end-pos,count);
#endif
#ifdef NET663
                beforeInput663(ip,pos,nh,end-pos,proto,wasAcc661);
#endif
#ifdef NET662
                beforeInput662(b+at,ip,pos,nh,ip+pos,end-pos);
#endif
#ifdef NET640
                if(nh==17 && end-pos>=8 && !memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstUDP++;
#endif
                if(proto==17 && plen>=8 && (((unsigned)ip[40]<<8)|ip[41])==5353){
                    frMDNS++;
                    md633(ip+48,plen-8);
                }
                if(nh==58 && end-pos>=8){
#ifdef NET640
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) dstICMP6++;
#endif
                    unsigned kind=ip[pos];
                    if(kind==130||kind==131||kind==132||kind==143)frMLD++;
                    else if(kind==133)frRS++;
                    else if(kind==134)frRA++;
                    else if(kind==135){
                        frNS++;
#ifdef NET657
                        u8_t src_nz=0;
                        for(unsigned si=0;si<16;si++) src_nz|=ip[8+si];
                        if(!src_nz) pair657_inc(P657_NsDad);
                        else if(end-pos>=24 && !memcmp(ip+pos+8,netif_ip6_addr(&iface,0)->addr,16)) pair657_inc(P657_NsForUs);
                        else pair657_inc(P657_NsOther);
#endif
                    }
                    else if(kind==136){frNA++; if(phoneSeen && end-pos>=24 &&
                        !memcmp(ip+pos+8,phone6,16)) naMatch++;}
                }
#ifdef NET652
                if(nh==6) segment652(ip,ip+pos,end-pos,accepted!=0);
#ifdef NET654
                if(nh==6) before654(&event654,ip,ip+pos,end-pos);
#endif
#endif
                if(nh==6 && end-pos>=20){
                    const u8_t *tcp=ip+pos;
#ifdef NET640
                    if(!memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) {
                        dstTCP++;
                        if((((unsigned)tcp[2]<<8)|tcp[3])==7000) {
                            dst7000++;
#ifdef NET657
                            if(pair655_stats()[V655_PvM4Sent]) pair657_inc(P657_PostM4Rx);
#endif
#ifdef NET648
                            n648TcpFlags|=tcp[13];
                            unsigned th8=(tcp[12]>>4)*4u;
                            if(th8>=20 && th8<=end-pos) {
                                unsigned pay=(end-pos)-th8;
                                if(pay>n648TcpMaxPay) n648TcpMaxPay=pay;
                            }
#endif
                        }
                    }
#endif
                    unsigned th=(tcp[12]>>4)*4u;
                    if(th>=20 && th<=end-pos && (tcp[13]&0x17)==2){
                        if(memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16))otherAddr++;
                        else if((((unsigned)tcp[2]<<8)|tcp[3])!=7000)otherPort++;
                        else syn7000++;
                    }
                }
            }
            struct pbuf *p=pbuf_alloc(PBUF_RAW,len,PBUF_POOL);
            if(!p){
#ifdef NET654
                after654(&event654,2);
#endif
#ifdef NET661
                afterInput661(0,0,wasAcc661);
#endif
#ifdef NET662
                afterInput662(0);
#endif
                return -6;
            }
#ifdef NET661
            if(pbuf_take(p,b+at,len)!=ERR_OK){
#ifdef NET654
                after654(&event654,2);
#endif
                afterInput661(0,0,wasAcc661);
#ifdef NET662
                afterInput662(0);
#endif
                pbuf_free(p);return -7;
            }
            if(iface.input(p,&iface)!=ERR_OK){
#ifdef NET654
                after654(&event654,2);
#endif
                afterInput661(1,0,wasAcc661);
#ifdef NET662
                afterInput662(0);
#endif
                pbuf_free(p);return -7;
            }
            afterInput661(1,1,wasAcc661);
#ifdef NET663
            afterInput663();
#endif
#ifdef NET662
            afterInput662(1);
            tick662();
#endif
#else
            if(pbuf_take(p,b+at,len)!=ERR_OK || iface.input(p,&iface)!=ERR_OK){
#ifdef NET654
                after654(&event654,2);
#endif
                pbuf_free(p);return -7;
            }
#endif
#ifdef NET654
            after654(&event654,1);
#endif
#ifdef NET652
            if(tcp_active_pcbs || d652[D652_LastStateMask]) states652();
#endif
        }
        rxBlocks++;blocks++;
#ifdef NET648
        if(accepted) n648PostAccBlocks++;
#endif
        unsigned used=total;
        if((total%512)==0 && off+total<size && rx[off+total]==0){used=total+1;rxPad++;}
        off+=used;
    }
    if(blocks>1)rxMulti++;
#ifdef NET640
    nd640_sample();
#endif
    return 0;
}
static err_t start(struct netif *n){
    n->name[0]='n';n->name[1]='c';n->mtu=1500;
    n->flags=NETIF_FLAG_MLD6|NETIF_FLAG_ETHERNET|NETIF_FLAG_BROADCAST;
    n->hwaddr_len=6;memcpy(n->hwaddr,hardware,6);
    n->output_ip6=ethip6_output;n->linkoutput=emit;
    return ERR_OK;
}
#ifdef NET665
static struct tcp_pcb *pcb665;
static void step665(void){
    if(!pcb665 || !pair665_pending())return;
    size_t rlen=pair665_step(clock_ms,n649OutBuf,sizeof(n649OutBuf),16);
    if(rlen>0){
#ifdef NET653
#ifdef NET667
        m4Pending667=1;
#endif
        write653(pcb665,n649OutBuf,(u16_t)rlen,0);
#ifdef NET667
        m4Pending667=0;
#endif
#else
        if(tcp_write(pcb665,n649OutBuf,(u16_t)rlen,TCP_WRITE_FLAG_COPY)==ERR_OK)
            tcp_output(pcb665);
#endif
    }
}
#endif
static void lost(void *arg,err_t err){
#ifdef NET680
    if(!ctrlFinRstAt680 && !st670[P670_Setup1Seen]) ctrlFinRstAt680=clock_ms?clock_ms:1u;
#endif
#ifdef NET665
    pcb665=0;
    pair665_cancel();
#endif
#ifdef NET652
    ++d652[D652_Lost];
#ifdef NET654
    if(err==ERR_RST) ++resetErrors654;
#endif
#endif
#ifdef NET675
    tl675_on_ctrl_end(&tl675, err==ERR_RST ? TL675_CTRL_END_RST : TL675_CTRL_END_ERR, clock_ms);
#endif
#ifdef NET661
    lost661();
#endif
    failed++;
}
static err_t receive(void *arg,struct tcp_pcb *p,struct pbuf *data,err_t err){
#ifdef NET652
    if(data) receive652(data->tot_len);
    else ++d652[D652_PeerClose];
#endif
#ifdef NET661
    appRecv661(data ? data->tot_len : 0u);
#endif
    if(!data){
#ifdef NET680
        if(!ctrlFinRstAt680 && !st670[P670_Setup1Seen]) ctrlFinRstAt680=clock_ms?clock_ms:1u;
#endif
#ifdef NET675
        tl675_on_ctrl_end(&tl675, TL675_CTRL_END_EOF, clock_ms);
#endif
#ifdef NET665
        pcb665=0;
        pair665_cancel();
#endif
        if(tcp_close(p)!=ERR_OK){failed++;tcp_abort(p);return ERR_ABRT;}
        closed++;return ERR_OK;
    }
    /* Counters only. Do not retain received content. */
#ifdef NET648
    if(!n648FirstMethod && data->tot_len>0) {
        u8_t head[48];
        unsigned hlen=data->tot_len<sizeof(head)?(unsigned)data->tot_len:(unsigned)sizeof(head);
        hlen=pbuf_copy_partial(data,head,hlen,0);
        if(hlen>=5 && !memcmp(head,"POST ",5)) n648FirstMethod=1;
        else if(hlen>=4 && !memcmp(head,"GET ",4)) n648FirstMethod=2;
        else if(hlen>=6 && !memcmp(head,"SETUP ",6)) n648FirstMethod=3;
        else n648FirstMethod=4;
        unsigned sp=0;
        while(sp<hlen && head[sp]!=' ') sp++;
        if(sp+1<hlen) {
            const u8_t *pt=head+sp+1;
            unsigned rem=hlen-(sp+1);
            if(rem>=11 && !memcmp(pt,"/pair-setup",11)) n648FirstPath=1;
            else if(rem>=12 && !memcmp(pt,"/pair-verify",12)) n648FirstPath=2;
            else if(rem>=5 && !memcmp(pt,"/info",5)) n648FirstPath=3;
            else n648FirstPath=4;
        }
    }
#endif
#ifdef NET649
    {
        u16_t off=0,rem=data->tot_len;
        while(rem>0){
            u16_t chunk=rem<sizeof(n649InBuf)?rem:(u16_t)sizeof(n649InBuf);
            pbuf_copy_partial(data,n649InBuf,chunk,off);
#ifdef NET653
            unsigned priorM2=pair649_stats()->m2Sent;
#endif
#ifdef NET667
            unsigned priorM4=pair649_stats()->m4Sent;
#endif
#ifdef NET656
            unsigned priorPvM4=pair655_stats()[V655_PvM4Sent];
#endif
#ifdef NET657
            unsigned priorM6=pair649_stats()->m6Sent;
#endif
            size_t rlen=pair649_feed(n649InBuf,chunk,clock_ms,n649OutBuf,sizeof(n649OutBuf));
            if(rlen>0){
#ifdef NET656
                pvM4Pending656=pair655_stats()[V655_PvM4Sent]>priorPvM4;
#endif
#ifdef NET657
                m6Pending657=pair649_stats()->m6Sent>priorM6;
#endif
#ifdef NET653
#ifdef NET667
            if(pair649_stats()->m4Sent>priorM4) m4Pending667=1;
#endif
                write653(p,n649OutBuf,(u16_t)rlen,pair649_stats()->m2Sent>priorM2);
#ifdef NET667
            m4Pending667=0;
#endif
#else
                if(tcp_write(p,n649OutBuf,(u16_t)rlen,TCP_WRITE_FLAG_COPY)==ERR_OK)
                    tcp_output(p);
#endif
            }
            off=(u16_t)(off+chunk);
            rem=(u16_t)(rem-chunk);
        }
    }
#endif
#ifdef NET680
    ctrlLastRxMs680=clock_ms;
#endif
    received+=data->tot_len;
    tcp_recved(p,data->tot_len);pbuf_free(data);return ERR_OK;
}
static err_t accept_one(void *arg,struct tcp_pcb *p,err_t err){
    if(!p || err!=ERR_OK)return ERR_VAL;
#ifdef NET680
    if(pcb665 && pcb665!=p){
        struct tcp_pcb *old=pcb665;
        pcb665=0;
        tcp_arg(old,0);tcp_recv(old,0);tcp_err(old,0);tcp_sent(old,0);
        tcp_abort(old);
    }
    if(!st670[P670_Setup1Seen]){
        tl675.st[T675_CtrlEndKind]=0u;
        tl675.st[T675_CtrlEndMs]=0u;
        tl675.st[T675_Flags]&=~T675_F_CTRL_END;
    }
    ctrlAcceptMs680=clock_ms;
    ctrlLastRxMs680=clock_ms;
    ctrlFinRstAt680=0;
#endif
#ifdef NET652
    if(!accepted) d652[D652_AcceptMs]=now652();
#ifdef NET660
    if(!accepted) {
        link660[L660_SaAtAccept]=saFull;
        link660[L660_SynAtAccept]=syn7000;
    }
#endif
    states652();
#endif
#ifdef NET662
    if(!accepted) accept662();
#endif
#ifdef NET649
    pair649_reset_conn();
#endif
#ifdef NET665
    pcb665=p;
#endif
#ifdef NET673
    tcp_nagle_disable(p);
#endif
    accepted++;tcp_recv(p,receive);tcp_err(p,lost);return ERR_OK;
}
int boot(unsigned id,const u8_t *mac){
#ifdef NET644
    if(id!=4 || state==1 || !mac || (mac[0]&1) || !(mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]))return 4;
#else
    if(id!=5 || state==1 || !mac || (mac[0]&1) || !(mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]))return 4;
#endif
    if(state==2)stop633();
    accepted=received=closed=failed=0;
#ifdef NET652
    reset652();
#endif
#ifdef NET653
    reset653();
#endif
#ifdef NET654
    reset654();
#endif
#ifdef NET660
    reset660();
#endif
#ifdef NET661
    reset661();
#endif
#ifdef NET662
    reset662();
#endif
#ifdef NET663
    reset663();
#endif
#ifdef NET665
    pcb665=0;
    pair665_cancel();
#endif
#ifdef NET670
    memset(st670,0,sizeof st670);
#endif
#ifdef NET674
    scr674_reset_state(&scr674);
#endif
#ifdef NET675
    tl675_reset(&tl675, clock_ms);
#endif
#ifdef NET676
    scr676_reset(&scr676);
#endif
#ifdef NET678
    cmd678_reset(&cmd678);
    evPcb678 = 0;
#endif
#ifdef NET680
    memset(d680,0,sizeof d680);
    d680[N680_Flags]|=N680_F_REASM_ACTIVE;
    ntpPeerPort680=0;ntpLastTxMs680=0;
    scrPcb680=0;scrAcceptMs680=0;fkfSent680=0;
    ctrlAcceptMs680=ctrlLastRxMs680=ctrlFinRstAt680=0;
    rxJustActive680=0;rxStreamLen680=0;rxOptPad680=0;
    memset(rxStream680,0,sizeof rxStream680);
#endif
#ifdef NET682
    memset(d682,0,sizeof d682);
    curUsbCount682=0;curPrevNtb682=0;
#endif
#ifdef NET683
    memset(d683,0,sizeof d683);
    aud683_wipe_mem(audStream683,sizeof audStream683);
    aud683_wipe_mem(audPktBuf683,sizeof audPktBuf683);
    aud683_wipe_mem(audPlainBuf683,sizeof audPlainBuf683);
    audDataPcb683[0]=audDataPcb683[1]=0;
    audCtrlPcb683[0]=audCtrlPcb683[1]=0;
    nightGenSent683=0u;nightInitSent683=0u;
#endif
#ifdef NET684
    memset(d684,0,sizeof d684);
    lastKfGen684=0u;lastKfTxMs684=0u;changeModesSent684=0u;
#ifdef NET693
    lastIdrMs693=0u;lastIdrCount693=0u;lastDecErr693=0u;lastPeriodicKfMs693=0u;
#ifdef NET695
    lastResumeKf695=0u;
#endif
#endif
#endif
#ifdef NET687
    memset(d687,0,sizeof d687);
    scrPendingRecved687=0u;scrHoldSinceMs687=0u;scrBpActive687=0u;
#endif
#ifdef NET688
    memset(d688,0,sizeof d688);
    focusSent688=0u;ntpSynced688=0u;ntpOffSec688=0;scrDripCounted688=0u;
#endif
    syn7000=queued=submitted=full=shortWrite=writeError=cancelled=nonFirst=fragHead=unclassified=otherAddr=otherPort=saFull=nsFull=naFull=0;
    rxBlocks=rxPad=rxMulti=txPad=0;
    lastFeedErr=maxFrame=rxTailMax=rxTailNZ=0;
    tailSamples=tailZero=tailPrint=tailNonAscii=tailMaxRunZero=0;
    frIPv6=frUDP=frTCP=frICMP6=frOther=frNonIP=0;
    frMDNS=frMLD=frNS=frNA=frRA=frRS=0;
    mdQuery=mdReply=mdQAirplay=mdQRaop=mdQSvc=mdQOther=mdOther=0;
    mdOLabLen=mdOLabCnt=mdOUnderscore=mdOAlpha=mdOOtherChar=0;
    mdQCompanion=mdQCtrl=mdQCarplay=mdQRemoted=mdQMobdev=0;
    clReply=clQuery=0;
    phoneSeen=nsSent=naMatch=0; memset(phone6,0,16);
#ifdef NET640
    inSubmitted=ndState=ndSeen=ndChanges=ndQueued=0;
    dstAny=dstTCP=dst7000=dstUDP=dstICMP6=0;
#endif
#ifdef NET645
    outTimeoutCancel=outStopCancel=inTimeoutCancel=inStopCancel=maxOutWaitMs=0;
#endif
#ifdef NET647
    n647FirstEth=n647Arp=n647Ipv4=n647OtherEth=0;
    n647V4Udp=n647V4Tcp=n647V4Syn=n647V4Syn7000=n647V4Icmp=n647V4Dhcp=n647V4Mdns=0;
#endif
#ifdef NET648
    n648PostAccBlocks=n648PostAccV6=n648PostAccNonIP=n648PostAccTx=0;
    n648TcpFlags=n648TcpMaxPay=n648FragProto=n648TcpState=0;
    n648FirstMethod=n648FirstPath=0;
#endif
    frOtherNHHop=frOtherNHOpt=frOtherNHFrag=frOtherNHOther=frOtherNHLast=0;
    frExtWalked=frExtUDP=frExtTCP=frExtICMP6=frExtOther=frExtBad=0;
    seq633=0;ntx=0;
    memset(rx,0,sizeof rx);memset(tx,0,sizeof tx);memset(txlen,0,sizeof txlen);
    pending=writing=since=index633=previous=started=cancelling=stopping=0;
#ifdef NET673
    inPending673=inCancelling673=outPending673=outCancelling673=outSince673=0;
#endif
    memcpy(hardware,mac,6);
#ifdef NET649
    pair649_init(hardware);
#endif
    state=2;
    lwip_init();
    if(!netif_add_noaddr(&iface,0,start,ethernet_input)){state=0;return 1;}
    netif_added=1;
#ifdef NET647
    {
        ip6_addr_t ll;
        IP6_ADDR(&ll,PP_HTONL(0xfe800000UL),0,0,PP_HTONL(2UL));
        netif_ip6_addr_set(&iface,0,&ll);
        netif_ip6_addr_set_state(&iface,0,IP6_ADDR_PREFERRED);
    }
#else
    netif_create_ip6_linklocal_address(&iface,1);
    netif_ip6_addr_set_state(&iface,0,IP6_ADDR_PREFERRED);
#endif
    netif_set_default(&iface);netif_set_link_up(&iface);netif_set_up(&iface);
    struct tcp_pcb *p=tcp_new_ip_type(IPADDR_TYPE_V6);
    if(!p || tcp_bind(p,IP6_ADDR_ANY,7000)!=ERR_OK){stop633();return 2;}
    p=tcp_listen(p);
    if(!p){stop633();return 3;}
    tcp_accept(p,accept_one);listener=p;
#ifdef NET670
    { struct tcp_pcb *ev=tcp_new_ip_type(IPADDR_TYPE_V6);
      if(ev && tcp_bind(ev,IP6_ADDR_ANY,7001)==ERR_OK) { ev=tcp_listen(ev); if(ev){ tcp_accept(ev,ev_accept670); evListen670=ev; } }
      else if(ev) tcp_abort(ev); }
    { struct tcp_pcb *sc=tcp_new_ip_type(IPADDR_TYPE_V6);
      if(sc && tcp_bind(sc,IP6_ADDR_ANY,7003)==ERR_OK) { sc=tcp_listen(sc); if(sc){ tcp_accept(sc,scr_accept670); scrListen670=sc; } }
      else if(sc) tcp_abort(sc); }
    { struct udp_pcb *up=udp_new_ip_type(IPADDR_TYPE_V6);
      if(up && udp_bind(up,IP6_ADDR_ANY,7002)==ERR_OK) { udp_recv(up,ntp_recv670,0); ntpPcb670=up; }
      else if(up) udp_remove(up); }
#ifdef NET688
    { struct udp_pcb *kp=udp_new_ip_type(IPADDR_TYPE_V6);
      if(kp && udp_bind(kp,IP6_ADDR_ANY,7008)==ERR_OK) { udp_recv(kp,ka_recv688,0); kaPcb688=kp; }
      else if(kp) udp_remove(kp); }
#endif
#ifdef NET683
    for(unsigned ai=0;ai<2u;ai++){
        u16_t dport=(u16_t)(ai==0u?7004u:7006u);
        u16_t cport=(u16_t)(ai==0u?7005u:7007u);
        struct udp_pcb *dp=udp_new_ip_type(IPADDR_TYPE_V6);
        if(dp && udp_bind(dp,IP6_ADDR_ANY,dport)==ERR_OK){ udp_recv(dp,aud683_udp_recv,(void*)(uintptr_t)ai); audDataPcb683[ai]=dp; }
        else if(dp) udp_remove(dp);
        struct udp_pcb *cp=udp_new_ip_type(IPADDR_TYPE_V6);
        if(cp && udp_bind(cp,IP6_ADDR_ANY,cport)==ERR_OK){ udp_recv(cp,aud683_ctrl_recv,(void*)(uintptr_t)ai); audCtrlPcb683[ai]=cp; }
        else if(cp) udp_remove(cp);
    }
#endif
#endif
    state=1;return 0;
}

#ifdef NET640
/* Check the exact textual IPv6 address passed to the startup request against
   the live interface and listening PCB. Numeric readiness only; no addresses. */
unsigned verify_ready640(const u8_t *text){
    if(state!=1 || !listener || !netif_added || !text || !text[0]) return 0;
    ip6_addr_t declared;
    const ip6_addr_t *actual=netif_ip6_addr(&iface,0);
    unsigned ok=0;
    if(!ip6addr_aton((const char*)text,&declared)) return 0;
    if(ip6_addr_cmp_zoneless(&declared,actual)) ok|=1;
    if(listener->local_port==7000) ok|=2;
    if(netif_is_up(&iface) && netif_is_link_up(&iface)) ok|=4;
    if(listener->state==LISTEN && IP_IS_V6(&listener->local_ip) &&
       (ip_addr_isany(&listener->local_ip) ||
        ip6_addr_cmp_zoneless(ip_2_ip6(&listener->local_ip),actual)) &&
       ip6_addr_ispreferred(netif_ip6_addr_state(&iface,0))) ok|=8;
    return ok;
}
#endif

int entry(void *h,unsigned reason,void *reserved){return 1;}
unsigned stats633(unsigned i){
#ifdef NET663
    if(i-LINK663_BASE<LINK663_COUNT) return link663[i-LINK663_BASE];
#endif
#ifdef NET662
    if(i-LINK662_BASE<LINK662_COUNT) return link662[i-LINK662_BASE];
#endif
#ifdef NET661
    if(i-LINK661_BASE<LINK661_COUNT) return link661[i-LINK661_BASE];
#endif
#ifdef NET660
    if(i-LINK660_BASE<LINK660_COUNT) return link660[i-LINK660_BASE];
#endif
#ifdef NET658
    if(i-POSTM4_658_BASE<POSTM4_658_COUNT) return pair658_stats()[i-POSTM4_658_BASE];
#endif
#ifdef NET657
    if(i-POSTM4_657_BASE<POSTM4_657_COUNT) return pair657_stats()[i-POSTM4_657_BASE];
#endif
#ifdef NET656
    if(i-POSTM4_656_BASE<POSTM4_656_COUNT) {
        unsigned k=i-POSTM4_656_BASE;
        if(k==P656_TcpUnacked) return tcp_active_pcbs?(unsigned)(tcp_active_pcbs->snd_lbb-tcp_active_pcbs->lastack):0u;
        if(k==P656_TcpRcvWnd) return tcp_active_pcbs?(unsigned)tcp_active_pcbs->rcv_wnd:0u;
        return pair656_stats()[k];
    }
#endif
#ifdef NET683
    if(i-NET683_BASE<NET683_COUNT) return d683[i-NET683_BASE];
#endif
#ifdef NET684
    if(i-NET684_BASE<NET684_COUNT) return d684[i-NET684_BASE];
#endif
#ifdef NET687
    if(i-NET687_BASE<NET687_COUNT) return d687[i-NET687_BASE];
#endif
#ifdef NET688
    if(i-NET688_BASE<NET688_COUNT) return d688[i-NET688_BASE];
#endif
#ifdef NET682
    if(i-NET682_BASE<NET682_COUNT) return d682[i-NET682_BASE];
#endif
#ifdef NET680
    if(i-NET680_BASE<NET680_COUNT) return d680[i-NET680_BASE];
#endif
#ifdef NET678
    if(i-CMD678_BASE<CMD678_COUNT) return cmd678.st[i-CMD678_BASE];
#endif
#ifdef NET676
    if(i-SCREEN676_BASE<SCREEN676_COUNT) return scr676.v[i-SCREEN676_BASE];
#endif
#ifdef NET675
    if(i-TIMELINE675_BASE<TIMELINE675_COUNT) {
        unsigned k=i-TIMELINE675_BASE;
#ifdef NET673
        if(k==T675_UsbInPending673 && state==1 && !(tl675.st[T675_Flags] & T675_F_USB_STOP_LATCHED))
            return inPending673!=0;
#endif
        return tl675.st[k];
    }
#endif
#ifdef NET674
    if(i-SCREEN674_BASE<SCREEN674_COUNT) return scr674.st[i-SCREEN674_BASE];
#endif
#ifdef NET670
    if(i-POSTM4_670_BASE<POSTM4_670_COUNT) return pair670_stats()[i-POSTM4_670_BASE];
#endif
#ifdef NET667
    if(i-POSTM4_667_BASE<POSTM4_667_COUNT) return pair667_stats()[i-POSTM4_667_BASE];
#endif
#ifdef NET655
    if(i-VERIFY655_BASE<VERIFY655_COUNT) return pair655_stats()[i-VERIFY655_BASE];
#endif
#ifdef NET654
    if(i-EVENTS654_BASE<EVENTS654_COUNT) return d654[i-EVENTS654_BASE];
#endif
#ifdef NET653
    if(i-DELIVERY653_BASE<DELIVERY653_COUNT) return d653[i-DELIVERY653_BASE];
#endif
#ifdef NET652
    if(i-FIRST652_BASE<FIRST652_COUNT) return d652[i-FIRST652_BASE];
#endif
    switch(i){
        case 0:return accepted;
        case 1:return received;
        case 2:return closed;
        case 3:return failed;
        case 4:return ntx;
        case 5:return tcp_active_pcbs!=0;
        case 6:return tcp_tw_pcbs!=0;
        case 7:return state;
        case 8:return clock_ms;
        case 9:return rxBlocks;
        case 10:return rxPad;
        case 11:return rxMulti;
        case 12:return txPad;
        case 13:return lastFeedErr;
        case 14:return maxFrame;
        case 15:return rxTailMax;
        case 16:return rxTailNZ;
        case 17:return syn7000;
        case 18:return tailSamples;
        case 19:return tailZero;
        case 20:return tailPrint;
        case 21:return tailNonAscii;
        case 22:return tailMaxRunZero;
        case 23:return frIPv6;
        case 24:return frUDP;
        case 25:return frTCP;
        case 26:return frICMP6;
        case 27:return frOther;
        case 28:return frNonIP;
        case 29:return frMDNS;
        case 30:return frMLD;
        case 31:return frNS;
        case 32:return frNA;
        case 33:return frRA;
        case 34:return frRS;
        case 35:return mdQuery;
        case 36:return mdReply;
        case 37:return mdQAirplay;
        case 38:return mdQRaop;
        case 39:return mdQSvc;
        case 40:return mdQOther;
        case 41:return mdOther;
        case 42:return mdOLabLen;
        case 43:return mdOLabCnt;
        case 44:return mdOUnderscore;
        case 45:return mdOAlpha;
        case 46:return mdOOtherChar;
        case 47:return frOtherNHHop;
        case 48:return frOtherNHOpt;
        case 49:return frOtherNHFrag;
        case 50:return frOtherNHOther;
        case 51:return frOtherNHLast;
        case 52:return frExtWalked;
        case 53:return frExtUDP;
        case 54:return frExtTCP;
        case 55:return frExtICMP6;
        case 56:return frExtOther;
        case 57:return frExtBad;
        case 58:return mdQCompanion;
        case 59:return mdQCtrl;
        case 60:return mdQCarplay;
        case 61:return mdQRemoted;
        case 62:return mdQMobdev;
        case 63:return clQuery;
        case 64:return clReply;
        case 65:return queued;
        case 66:return submitted;
        case 67:return full;
        case 68:return shortWrite;
        case 69:return writeError;
        case 70:return cancelled;
        case 71:return nonFirst;
        case 72:return fragHead;
        case 73:return unclassified;
        case 74:return otherAddr;
        case 75:return otherPort;
        case 76:return saFull;
        case 77:return nsFull;
        case 78:return naFull;
        case 79:return phoneSeen;
        case 80:return nsSent;
        case 81:return naMatch;
#ifdef NET640
        case 82:return inSubmitted;
        case 83:return ndState;
        case 84:return ndSeen;
        case 85:return ndChanges;
        case 86:return ndQueued;
        case 87:return dstAny;
        case 88:return dstTCP;
        case 89:return dst7000;
        case 90:return dstUDP;
        case 91:return dstICMP6;
#endif
#ifdef NET645
        case 92:return (pending && !writing)?1u:0u;
        case 93:return outTimeoutCancel;
        case 94:return outStopCancel;
        case 95:return inTimeoutCancel;
        case 96:return inStopCancel;
        case 97:return maxOutWaitMs;
#endif
#ifdef NET647
        case 98:return n647FirstEth;
        case 99:return n647Arp;
        case 100:return n647Ipv4;
        case 101:return n647OtherEth;
        case 102:return n647V4Udp;
        case 103:return n647V4Tcp;
        case 104:return n647V4Syn;
        case 105:return n647V4Syn7000;
        case 106:return n647V4Icmp;
        case 107:return n647V4Dhcp;
        case 108:return n647V4Mdns;
#endif
#ifdef NET648
        case 109:return n648PostAccBlocks;
        case 110:return n648PostAccV6;
        case 111:return n648PostAccNonIP;
        case 112:return n648PostAccTx;
        case 113:return n648TcpFlags;
        case 114:return n648TcpMaxPay;
        case 115:return n648FragProto;
        case 116:return n648TcpState;
        case 117:return n648FirstMethod;
        case 118:return n648FirstPath;
#endif
#ifdef NET649
        case 119:return pair649_stats()->reqCount;
        case 120:return pair649_stats()->m1Flags;
        case 121:return pair649_stats()->m1Len;
        case 122:return pair649_stats()->m2Sent;
        case 123:return pair649_stats()->m3Seen;
        case 124:return pair649_stats()->m3Ok;
        case 125:return pair649_stats()->m4Sent;
        case 126:return pair649_stats()->m5Seen;
        case 127:return pair649_stats()->m5DecOk;
        case 128:return pair649_stats()->m6Sent;
        case 129:return pair649_stats()->pvSeen;
        case 130:return pair649_stats()->pvM1Len;
        case 131:return pair649_stats()->lastErr;
        case 132:return pair649_stats()->stageMs;
#ifdef NET651
        case 133:return pair649_stats()->m1Method;
        case 134:return pair649_stats()->m4MfiSent;
        case 135:return pair649_stats()->m4Len;
        case 136:return pair649_stats()->m4MfiErr;
        case 137:return pair649_stats()->postM4Bytes;
        case 138:return pair649_stats()->postM4First;
#endif
#endif
        default:return 0;
    }
}
static void stop633(void){
    if(state==0)return;
#ifdef NET674
    if(state==1) {
#ifdef NET675
        int scr_was_active = (scr674.activePcb != 0);
        unsigned usb_in_pend = 0u;
#ifdef NET673
        usb_in_pend = inPending673 != 0;
#endif
#endif
#ifdef NET681
        if(touch681_link()) {
            Touch681 *t=touch681_link();
            if(t->wire)M681(t,HeldWire)=1;
            touch681_reset(0);
        }
#endif
        scr674_on_stop(&scr674, clock_ms);
#ifdef NET675
        tl675_on_stop(&tl675, &scr674, scr_was_active, usb_in_pend, clock_ms);
#endif
#ifdef NET676
        scr676_wipe(scr676.key, sizeof(scr676.key));
        scr676_wipe(scr676_body_buf, sizeof(scr676_body_buf));
#endif
#ifdef NET678
        cmd678_wipe_mem(cmd678.ev_write_key, sizeof(cmd678.ev_write_key));
        evPcb678 = 0;
#endif
#ifdef NET680
        cmd678_wipe_mem(cmd678.ev_read_key, sizeof(cmd678.ev_read_key));
        cmd678_wipe_mem(cmd678.ev_in_buf, sizeof(cmd678.ev_in_buf));
        cmd678.ev_read_key_ready = 0u;
        cmd678.ev_in_len = 0u;
        scrPcb680 = 0;
        memset(rxStream680, 0, sizeof rxStream680);
        rxStreamLen680 = 0;
        rxOptPad680 = 0;
#endif
    }
#endif
#ifdef NET652
    if(state==1) states652();
#endif
    if(listener){
        if(tcp_close(listener)!=ERR_OK)tcp_abort(listener);
        listener=0;
    }
#ifdef NET670
    if(evListen670){ if(tcp_close(evListen670)!=ERR_OK)tcp_abort(evListen670); evListen670=0; }
    if(scrListen670){ if(tcp_close(scrListen670)!=ERR_OK)tcp_abort(scrListen670); scrListen670=0; }
    if(ntpPcb670){ udp_remove(ntpPcb670); ntpPcb670=0; }
#ifdef NET688
    if(kaPcb688){ udp_remove(kaPcb688); kaPcb688=0; }
    focusSent688=0u;ntpSynced688=0u;ntpOffSec688=0;
#endif
#ifdef NET683
    for(unsigned ai=0;ai<2u;ai++){
        if(audDataPcb683[ai]){ udp_remove(audDataPcb683[ai]); audDataPcb683[ai]=0; }
        if(audCtrlPcb683[ai]){ udp_remove(audCtrlPcb683[ai]); audCtrlPcb683[ai]=0; }
    }
    aud683_wipe_mem(audStream683,sizeof audStream683);
    aud683_wipe_mem(audPktBuf683,sizeof audPktBuf683);
    aud683_wipe_mem(audPlainBuf683,sizeof audPlainBuf683);
    nightGenSent683=0u;nightInitSent683=0u;
#endif
#ifdef NET684
    lastKfGen684=0u;lastKfTxMs684=0u;changeModesSent684=0u;
#ifdef NET693
    lastIdrMs693=0u;lastIdrCount693=0u;lastDecErr693=0u;lastPeriodicKfMs693=0u;
#ifdef NET695
    lastResumeKf695=0u;
#endif
#endif
#endif
#endif
#ifdef NET657
    if(tcp_active_pcbs) {
        pair657_set(P657_LiveWndStop,(unsigned)tcp_active_pcbs->rcv_wnd);
        pair657_set(P657_LiveUnackStop,(unsigned)(tcp_active_pcbs->snd_lbb-tcp_active_pcbs->lastack));
    }
#endif
#ifdef NET648
    if(!n648TcpState && tcp_active_pcbs) n648TcpState=tcp_active_pcbs->state;
    while(tcp_active_pcbs){
        tcp_err(tcp_active_pcbs,0);
        tcp_abandon(tcp_active_pcbs,0);
    }
#else
    while(tcp_active_pcbs)tcp_abandon(tcp_active_pcbs,0);
#endif
    while(tcp_tw_pcbs)tcp_abort(tcp_tw_pcbs);
    if(netif_added){
        netif_set_link_down(&iface);
        netif_remove(&iface);
        netif_added=0;
    }
    state=2;
    memset(tx,0,sizeof tx);memset(rx,0,sizeof rx);memset(txlen,0,sizeof txlen);ntx=0;
    memset(hardware,0,6);
#ifdef NET662
    clearSecret662();
#endif
#ifdef NET665
    pcb665=0;
    pair665_cancel();
#endif
    pending=writing=since=index633=previous=started=cancelling=stopping=0;
#ifdef NET673
    inPending673=inCancelling673=outPending673=outCancelling673=outSince673=0;
#endif
}
/* Host19 ABI. Caller must own both pipes and restore the alternate setting.
   One nonblocking step; buffers remain owned until transfer release. */
typedef unsigned U;
typedef struct {
    U reserved[29];
    U (*bulk)(U,void*,void*,U,U,u8_t*,U);
    U gap[2];
    U (*complete)(U),(*status)(U,U*,U*);
    U gap34;
    U (*abort)(U,U),(*release)(U);
} Host633;
_Static_assert(offsetof(Host633,bulk)==116 && offsetof(Host633,release)==144,"Host19 layout");
#ifdef NET634
static u8_t *transfer634;
extern void count634(const u8_t *,U,U);
void bind634(u8_t *buf){transfer634=buf;}
#endif
#ifdef NET680
void port680_reset_ctrl(void){
    if(pcb665){
        struct tcp_pcb *old=pcb665;
        pcb665=0;
        tcp_arg(old,0);tcp_recv(old,0);tcp_err(old,0);tcp_sent(old,0);
        tcp_abort(old);
    }
    pair665_cancel();
    pair649_reset_conn();
    pair680_reseed_srp(clock_ms);
    ctrlFinRstAt680=0;
    ctrlAcceptMs680=0;
    ctrlLastRxMs680=clock_ms;
    d680[N680_CtrlResets]++;
    d680[N680_Flags]|=N680_F_RECOVERED;
}
unsigned port680_should_recover(unsigned now_ms){
    (void)now_ms;
    if(state!=1 || st670[P670_Setup1Seen] || !accepted || pair665_pending()) return 0u;
    if(!pcb665 && !ctrlFinRstAt680) return 0u;
    if(ctrlFinRstAt680 && (unsigned)(clock_ms-ctrlFinRstAt680)>=2000u) return 1u;
    if(pcb665 && (unsigned)(clock_ms-ctrlLastRxMs680)>=12000u) return 2u;
    return 0u;
}
void port680_note_recover_start(void){
    d680[N680_RecoverStarts]++;
    d680[N680_Flags]|=N680_F_RECOVERED;
}
unsigned port680_busy(void){
    return (pair665_pending() || ntx>0u || outPending673!=0u || rxJustActive680!=0u) ? 1u : 0u;
}
static void pump680_timers(void){
    if(ntpPcb670 && ntpPeerPort680 && phoneSeen &&
       (!ntpLastTxMs680 || (unsigned)(clock_ms-ntpLastTxMs680)>=1000u)){
        u8_t m[32];
        memset(m,0,sizeof m);
        m[0]=0x80;m[1]=0xD2;m[2]=0x00;m[3]=0x07;
#ifdef NET688
        u32_t sec=0x83AA7E80u+(clock_ms/1000u)+(ntpSynced688?(u32_t)ntpOffSec688:0u);
#else
        u32_t sec=0x83AA7E80u+(clock_ms/1000u);
#endif
        u32_t frac=(clock_ms%1000u)*4294967u;
        m[24]=(u8_t)(sec>>24);m[25]=(u8_t)(sec>>16);m[26]=(u8_t)(sec>>8);m[27]=(u8_t)sec;
        m[28]=(u8_t)(frac>>24);m[29]=(u8_t)(frac>>16);m[30]=(u8_t)(frac>>8);m[31]=(u8_t)frac;
        ip_addr_t peer;
        if(pcb665){
            peer=pcb665->remote_ip;
        }else{
            IP_SET_TYPE_VAL(peer,IPADDR_TYPE_V6);
            memcpy(ip_2_ip6(&peer)->addr,phone6,16);
        }
        struct pbuf *rp=pbuf_alloc(PBUF_TRANSPORT,32,PBUF_RAM);
        if(rp){
            if(pbuf_take(rp,m,32)==ERR_OK && udp_sendto(ntpPcb670,rp,&peer,ntpPeerPort680)==ERR_OK){
                st670[P670_NtpTx]++;
                d680[N680_NtpReqTx]++;
            }
            pbuf_free(rp);
        }
        ntpLastTxMs680=clock_ms?clock_ms:1u;
    }
    if(evPcb678 && scrPcb680 && !fkfSent680 && cmd678.ev_key_ready &&
#ifdef NET684
       !lastKfTxMs684 &&
#endif
       scr676.v[18]==0u && (unsigned)(clock_ms-scrAcceptMs680)>=1500u){
        uint8_t wire[280];
#ifdef NET684
        size_t wn=cmd684_seal_force_key_frame_uuid(&cmd678,wire,sizeof wire);
#else
        size_t wn=cmd680_seal_force_key_frame(&cmd678,wire,sizeof wire);
#endif
        if(wn>0 && tcp_write(evPcb678,wire,(u16_t)wn,TCP_WRITE_FLAG_COPY)==ERR_OK){
            tcp_output(evPcb678);
            fkfSent680=1u;
            d680[N680_Flags]|=N680_F_FKF_SENT;
            d680[N680_EvRxReply]++;
#ifdef NET684
            d684[N684_ForceKfTx]++;
            lastKfTxMs684=clock_ms?clock_ms:1u;
#endif
        }
        if(wn) cmd678_wipe_mem(wire,wn);
    }
}
#endif
int pump633(const Host633 *f,U in,U out,U now,U stop){
    if(!f || !in || !out || !f->bulk || !f->status || !f->abort || !f->release || !f->complete)return -1;
    if(state!=1)return -2;
#ifdef NET680
    rxJustActive680=0u;
#endif
#if defined(NET675) && defined(NET673)
    if(stop && !stopping) tl675_on_usb_stop_request(&tl675, inPending673 != 0);
#endif
#ifdef NET681
    if(stop && !stopping)touch681_pump(0,1);
#endif
    if(stop)stopping=1;
    stop=stopping;
    if(!stop && started){
        tick(now-previous);
#ifdef NET662
        tick662();
#endif
    }
    previous=now;started=1;
#ifdef NET673
    /* Full-duplex NCM: persistent non-aborting Bulk IN + independent Bulk OUT.
       Matches nbt-android-auto (cp_usb.c) and DiPlay (NcmUsbBridge.kt). */
    if(inPending673){
        U done=f->complete(inPending673);
        if(!done && stop && !inCancelling673){
            if(!f->abort(inPending673,0)){stopping=1;return -8;}
            inCancelling673=1;
        }
        if(done || (stop && inCancelling673 && f->complete(inPending673))){
            U count=0,error=0;
            U valid=done && f->status(inPending673,&count,&error) && !error;
            if(!f->release(inPending673)){stopping=1;return -9;}
#ifdef NET675
            U was_cancelling=inCancelling673;
#endif
            inPending673=inCancelling673=0;
#ifdef NET675
            if(done && !was_cancelling) tl675_on_usb_in_done(&tl675, valid && count > 0, stop ? 1 : 0, clock_ms);
#endif
            if(stop){
#ifdef NET645
                if(!done)inStopCancel++;
#endif
            }else{
#ifdef NET662
                completed662(0,0,valid?1u:0u,count);
#endif
                if(!valid){stop633();return -3;}
                if(count){
#ifdef NET680
                    rxJustActive680=1u;
#endif
#ifdef NET644
                    int frc=feed(4,count);
#else
                    int frc=feed(5,count);
#endif
#ifdef NET661
                    if(frc) feedErr661(frc);
#endif
#ifdef NET662
                    if(frc) feedErr662(frc);
#endif
                    if(frc){lastFeedErr=(unsigned)(-frc);return -5;}
                    lastFeedErr=0;
                }
            }
        }
    }
    if(!stop && !inPending673){
#ifdef NET683
        _Static_assert(sizeof rx == 32768u, "rx buffer must cover 32KB max read");
        U inLen683=usb_read_size683();
        inPending673=f->bulk(in,0,0,0x380,inLen683,rx,0);
#ifdef NET662
        submitted662(0,0,rx,inLen683,inPending673!=0);
#endif
#else
        inPending673=f->bulk(in,0,0,0x380,sizeof rx,rx,0);
#ifdef NET662
        submitted662(0,0,rx,sizeof rx,inPending673!=0);
#endif
#endif
        if(!inPending673){stop633();return -6;}
#ifdef NET640
        inSubmitted++;
#endif
    }
#ifdef NET665
    if(!stop)step665();
#endif
#ifdef NET680
    if(!stop)pump680_timers();
#ifdef NET681
    if(!stop)touch681_pump(pcb665 && scrPcb680 && scr674.activePcb==scrPcb680 &&
                          evPcb678 && cmd678.ev_key_ready && !st670[P670_TeardownSeen] &&
                          !tl675.st[T675_CtrlEndKind],0);
#endif
#ifdef NET683
    if(!stop && evPcb678 && cmd678.ev_key_ready && scr676.vid_ring &&
       scr676.vid_ring->magic==VID680_MAGIC){
        unsigned ngen=scr676.vid_ring->cfg683.nightModeGen;
        unsigned nreq=scr676.vid_ring->cfg683.nightModeReq?1u:0u;
        if(ngen!=nightGenSent683 || (nreq && nightGenSent683==0u && !nightInitSent683)){
            if(tcp_sndbuf(evPcb678)>=280u && tcp_sndqueuelen(evPcb678)<TCP_SND_QUEUELEN-1u){
                uint8_t nwire[280];
                size_t nwn=cmd683_seal_night_mode(&cmd678,(int)nreq,nwire,sizeof nwire);
                if(nwn>0u && tcp_write(evPcb678,nwire,(u16_t)nwn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                    tcp_output(evPcb678);
                    d683[N683_NightModeTx]++;
                    nightGenSent683=ngen;
                    nightInitSent683=1u;
                }
                cmd678_wipe_mem(nwire,sizeof nwire);
            }
        }
    }
#endif
#ifdef NET684
    if(!stop && scr676.vid_ring && scr676.vid_ring->magic==VID680_MAGIC){
        d684[N684_GopDrops]=scr676.vid_ring->cfg684.gop_drops;
        if(scr676.vid_ring->cfg684.need_idr || scr676.vid_ring->cfg684.gop_drops) d684[N684_Flags]|=N684_F_GOP_BROKEN;
    }
#ifdef NET688
    if(scrPcb680 && scrPendingRecved687>0u){
        uint32_t occ688=(scr676.vid_ring && scr676.vid_ring->magic==VID680_MAGIC)?
                        (uint32_t)(scr676.vid_ring->wr_seq-scr676.vid_ring->rd_seq):0u;
        unsigned held688=scrHoldSinceMs687?(unsigned)(clock_ms-scrHoldSinceMs687):0u;
#ifdef NET690
        if(stop || occ688<=3u){
            scr687_release_bp(clock_ms,0);
        } else if(held688>=2000u && occ688<14u){
            scr688_drip_bp(clock_ms);
        }
#elif defined(NET689)
        if(stop || occ688<=1u){
            scr687_release_bp(clock_ms,0);
        } else if(held688>=2000u && occ688<14u){
            scr688_drip_bp(clock_ms);
        }
#else
        if(stop || occ688<=2u){
            scr687_release_bp(clock_ms,0);
        } else if(held688>=2000u && occ688<7u){
            scr688_drip_bp(clock_ms);
        }
#endif
    }
    if(!stop && evPcb678 && cmd678.ev_key_ready && !focusSent688 &&
       st670[P670_RecordSeen]>0u){
        if(tcp_sndbuf(evPcb678)>=640u && tcp_sndqueuelen(evPcb678)<TCP_SND_QUEUELEN-2u){
            uint8_t rwire[256], twire[512];
            size_t rwn=cmd688_seal_request_ui(&cmd678,rwire,sizeof rwire);
            size_t twn=cmd688_seal_take_screen(&cmd678,twire,sizeof twire);
            int sent_any=0;
            if(rwn>0u && tcp_write(evPcb678,rwire,(u16_t)rwn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                d688[N688_FocusTx]++;
                sent_any=1;
            }
            if(twn>0u && tcp_write(evPcb678,twire,(u16_t)twn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                d688[N688_FocusTx]++;
                sent_any=1;
            }
            if(sent_any){
                tcp_output(evPcb678);
                focusSent688=1u;
            }
            cmd678_wipe_mem(rwire,sizeof rwire);
            cmd678_wipe_mem(twire,sizeof twire);
        }
    }
#elif defined(NET687)
    if(scrPcb680 && scrPendingRecved687>0u){
        uint32_t occ687=(scr676.vid_ring && scr676.vid_ring->magic==VID680_MAGIC)?
                        (uint32_t)(scr676.vid_ring->wr_seq-scr676.vid_ring->rd_seq):0u;
        unsigned held687=scrHoldSinceMs687?(unsigned)(clock_ms-scrHoldSinceMs687):0u;
        if(stop || occ687<=3u){
            scr687_release_bp(clock_ms,0);
        } else if(held687>=600u){
            scr687_release_bp(clock_ms,1);
        }
    }
#endif
#if (defined(NET686) && !defined(NET687)) || !defined(NET685)
    /* 6.84 sent WinXPlay's transferType=2 command. WinXPlay marks that path
       audio_release_requested: it returns MainAudio to the iPhone. 6.85/6.87
       leave the resource alone; 6.86 explicitly requests MainAudio with
       transferType=1 as an alternative protocol hypothesis. */
    if(!stop && evPcb678 && cmd678.ev_key_ready && !changeModesSent684 &&
       st670[P670_RecordSeen]>0u && cmd678.st[1]>0u && aud683_is_enabled()){
        if(tcp_sndbuf(evPcb678)>=280u && tcp_sndqueuelen(evPcb678)<TCP_SND_QUEUELEN-1u){
            uint8_t cwire[280];
#ifdef NET686
            size_t cwn=cmd686_seal_change_modes_audio_take(&cmd678,cwire,sizeof cwire);
#else
            size_t cwn=cmd684_seal_change_modes_audio(&cmd678,cwire,sizeof cwire);
#endif
            if(cwn>0u && tcp_write(evPcb678,cwire,(u16_t)cwn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                tcp_output(evPcb678);
                changeModesSent684=1u;
                d684[N684_ChangeModesTx]++;
            }
            cmd678_wipe_mem(cwire,sizeof cwire);
        }
    }
#endif
    if(!stop && evPcb678 && scrPcb680 && cmd678.ev_key_ready && scr676.vid_ring &&
       scr676.vid_ring->magic==VID680_MAGIC){
#ifdef NET693
        /* 6.93: track IDR cadence, trigger immediate need_idr on decoder decErr delta,
           and send a lightweight periodic forceKeyFrame every 25 s when skipDeblock=1
           has streamed without an IDR to prevent long-GOP green-blotch drift. */
        if(scr676.v[18]!=lastIdrCount693){
            lastIdrCount693=scr676.v[18];
            lastIdrMs693=clock_ms?clock_ms:1u;
        } else if(lastIdrMs693==0u && scr676.vid_ring->pushed>0u){
            lastIdrMs693=clock_ms?clock_ms:1u;
        }
        {
            uint32_t curDecErr=scr676.vid_ring->cfg688.dec_err_seq;
            if(curDecErr!=lastDecErr693){
                lastDecErr693=curDecErr;
                vid684_mark_gop_broken(scr676.vid_ring);
            }
        }
#ifdef NET695
        {
            uint32_t curResKf=scr676.vid_ring->cfg688.resume_kf_seq;
            if(curResKf!=lastResumeKf695){
                lastResumeKf695=curResKf;
                vid684_mark_gop_broken(scr676.vid_ring);
            }
        }
#endif
#endif
        unsigned kfgen=scr676.vid_ring->cfg684.force_kf_gen;
        /* Retry if a requested IDR was lost (e.g. a still-full ring).
           A late response cancels all outstanding work. */
#ifdef NET687
        unsigned interval684=kfgen!=lastKfGen684?500u:1200u;
#else
        unsigned interval684=kfgen!=lastKfGen684?1500u:3000u;
#endif
        if(scr676.vid_ring->cfg684.need_idr &&
           (lastKfTxMs684==0u || (unsigned)(clock_ms-lastKfTxMs684)>=interval684)){
            if(tcp_sndbuf(evPcb678)>=280u && tcp_sndqueuelen(evPcb678)<TCP_SND_QUEUELEN-1u){
                uint8_t kwire[280];
                size_t kwn=cmd684_seal_force_key_frame_uuid(&cmd678,kwire,sizeof kwire);
                if(kwn>0u && tcp_write(evPcb678,kwire,(u16_t)kwn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                    tcp_output(evPcb678);
                    lastKfGen684=kfgen;
                    lastKfTxMs684=clock_ms?clock_ms:1u;
                    d684[N684_ForceKfTx]++;
                }
                cmd678_wipe_mem(kwire,sizeof kwire);
            }
        }
#ifdef NET693
        else if(!scr676.vid_ring->cfg684.need_idr &&
                scr676.vid_ring->cfg684.skip_deblock &&
                scr676.vid_ring->pushed>0u &&
                lastIdrMs693!=0u &&
                (unsigned)(clock_ms-lastIdrMs693)>=25000u &&
                (lastPeriodicKfMs693==0u || (unsigned)(clock_ms-lastPeriodicKfMs693)>=25000u) &&
                (lastKfTxMs684==0u || (unsigned)(clock_ms-lastKfTxMs684)>=5000u)){
            if(tcp_sndbuf(evPcb678)>=280u && tcp_sndqueuelen(evPcb678)<TCP_SND_QUEUELEN-1u){
                uint8_t kwire[280];
                size_t kwn=cmd684_seal_force_key_frame_uuid(&cmd678,kwire,sizeof kwire);
                if(kwn>0u && tcp_write(evPcb678,kwire,(u16_t)kwn,TCP_WRITE_FLAG_COPY)==ERR_OK){
                    tcp_output(evPcb678);
                    lastPeriodicKfMs693=clock_ms?clock_ms:1u;
                    lastKfTxMs684=lastPeriodicKfMs693;
                    d684[N684_ForceKfTx]++;
                    scr676.vid_ring->cfg688.periodic_kf_tx++;
                }
                cmd678_wipe_mem(kwire,sizeof kwire);
            }
        }
#endif
    }
#endif
#endif
    if(outPending673){
        U done=f->complete(outPending673);
        U outLimit=(full || rxBlocks)?300u:50u;
        U expired=outCancelling673 || (!done && now-outSince673>=outLimit);
        if(done || stop || expired){
            if(!done && !outCancelling673){
                if(!f->abort(outPending673,0)){stopping=1;return -8;}
                outCancelling673=1;
            }
            if(done || f->complete(outPending673)){
                U count=0,error=0;
                U valid=done && f->status(outPending673,&count,&error) && !error;
                if(!f->release(outPending673)){stopping=1;return -9;}
#ifdef NET653
                completed653(index633,outCancelling673 || !done,valid,count);
#endif
#ifdef NET667
                completed667(index633,outCancelling673 || !done,valid,count);
#endif
#ifdef NET645
                U w=now-outSince673; if(w>maxOutWaitMs)maxOutWaitMs=w;
#endif
                if(outCancelling673 || !done){
                    cancelled++;
#ifdef NET645
                    if(stop)outStopCancel++; else outTimeoutCancel++;
#endif
#ifdef NET661
                    completed661(index633,0);
#endif
#ifdef NET662
                    completed662(1,index633,0,count);
#endif
                }else if(!valid){
                    writeError++;
#ifdef NET661
                    completed661(index633,0);
#endif
#ifdef NET662
                    completed662(1,index633,0,count);
#endif
                }else if(count!=txlen[index633]){
                    shortWrite++;
#ifdef NET661
                    completed661(index633,0);
#endif
#ifdef NET662
                    completed662(1,index633,0,count);
#endif
                }else{
                    full++;
#ifdef NET648
                    if(accepted) n648PostAccTx++;
#endif
#ifdef NET661
                    completed661(index633,1);
#endif
#ifdef NET662
                    completed662(1,index633,1,count);
#endif
                    const u8_t *buf=tx[index633];
                    unsigned pos=le(buf+20),sz=le(buf+22);
                    if(pos+sz<=count && sz>=54 && buf[pos+12]==0x86 && buf[pos+13]==0xdd){
                        const u8_t *ip=buf+pos+14;
                        if(ip[6]==6 && sz>=74 && (ip[53]&0x17)==0x12)saFull++;
                        if(ip[6]==58 && sz>=62 && ip[40]==135)nsFull++;
                        if(ip[6]==58 && sz>=62 && ip[40]==136)naFull++;
#ifdef NET660
                        written660(ip,sz);
#endif
                    }
                }
                outPending673=outCancelling673=0;
                if(++index633==ntx)index633=ntx=0;
            }
        }
    }
    if(!stop && !outPending673 && index633<ntx){
        outSince673=now;
        outPending673=f->bulk(out,0,0,0x100,txlen[index633],tx[index633],0);
#ifdef NET653
        submitted653(index633,outPending673!=0);
#endif
#ifdef NET667
        submitted667(index633,outPending673!=0);
#endif
#ifdef NET662
        submitted662(1,index633,tx[index633],txlen[index633],outPending673!=0);
#endif
        if(!outPending673){writeError++;stop633();return -6;}
        submitted++;
    }
    if(stop){
        if(!inPending673 && !outPending673){stop633();return 2;}
        return 0;
    }
    return 0;
#else
    if(pending){
        U done=f->complete(pending),count=0,error=0;
#ifdef NET645
        U outLimit=(full || rxBlocks)?300u:50u;
        U expired=cancelling || (!done && now-since>=(writing?outLimit:200u));
#elif defined(NET644)
        U outLimit=(full || rxBlocks)?300u:25u;
        U expired=cancelling || (!done && now-since>=(writing?outLimit:200u));
#else
        U expired=cancelling || (!done && now-since>=(writing?300:200));
#endif
        if(!done && !stop && !expired){
#ifdef NET665
            if(!writing)step665();
#endif
            return 0;
        }
        if(!done && !cancelling){
            if(!f->abort(pending,0)){stopping=1;return -8;}
            cancelling=1;
        }
        if(!done && !f->complete(pending))return -8;
        U valid=done && f->status(pending,&count,&error) && !error;
        if(!f->release(pending)){stopping=1;return -9;}
        if(writing){
#ifdef NET653
            completed653(index633,cancelling || !done,valid,count);
#endif
#ifdef NET667
            completed667(index633,cancelling || !done,valid,count);
#endif
#ifdef NET645
            U w=now-since; if(w>maxOutWaitMs)maxOutWaitMs=w;
#endif
            if(cancelling || !done){
                cancelled++;
#ifdef NET645
                if(stop)outStopCancel++; else outTimeoutCancel++;
#endif
#ifdef NET661
                completed661(index633,0);
#endif
#ifdef NET662
                completed662(1,index633,0,count);
#endif
            }
            else if(!valid){
                writeError++;
#ifdef NET661
                completed661(index633,0);
#endif
#ifdef NET662
                completed662(1,index633,0,count);
#endif
            }
            else if(count!=txlen[index633]){
                shortWrite++;
#ifdef NET661
                completed661(index633,0);
#endif
#ifdef NET662
                completed662(1,index633,0,count);
#endif
            }
            else {
                full++;
#ifdef NET648
                if(accepted) n648PostAccTx++;
#endif
#ifdef NET661
                completed661(index633,1);
#endif
#ifdef NET662
                completed662(1,index633,1,count);
#endif
                const u8_t *buf=tx[index633];
                unsigned pos=le(buf+20),sz=le(buf+22);
                if(pos+sz<=count && sz>=54 && buf[pos+12]==0x86 && buf[pos+13]==0xdd){
                    const u8_t *ip=buf+pos+14;
                    if(ip[6]==6 && sz>=74 && (ip[53]&0x17)==0x12)saFull++;
                    if(ip[6]==58 && sz>=62 && ip[40]==135)nsFull++;
                    if(ip[6]==58 && sz>=62 && ip[40]==136)naFull++;
#ifdef NET660
                    written660(ip,sz);
#endif
                }
            }
        }
        else {
#ifdef NET645
            if(cancelling || !done){
                if(stop)inStopCancel++; else inTimeoutCancel++;
            }
#endif
#ifdef NET662
            if(!stop) completed662(0,0,(!cancelling && done && valid)?1u:0u,count);
#endif
        }
        pending=cancelling=0;
        if(!stop){
            if(expired && !writing)return 1;
#ifdef NET644
            if(writing && (expired || !valid)){
                if(++index633==ntx)index633=ntx=0;
                return 1;
            }
#endif
            if(!valid){stop633();return -3;}
            if(writing){
                if(count!=txlen[index633]){stop633();return -4;}
#ifdef NET634
                count634(transfer634,count,1);
#endif
                if(++index633==ntx)index633=ntx=0;
            }else if(count){
#ifdef NET634
                if(count>sizeof rx)return -5;
                count634(transfer634,count,0);
                memcpy(rx,transfer634,count);
#endif
#ifdef NET644
                int frc=feed(4,count);
#else
                int frc=feed(5,count);
#endif
#ifdef NET661
                if(frc) feedErr661(frc);
#endif
#ifdef NET662
                if(frc) feedErr662(frc);
#endif
                if(frc){lastFeedErr=(unsigned)(-frc);return -5;}
                lastFeedErr=0;
            }
        }
    }
    if(stop){stop633();return 2;}
    writing=index633<ntx;
    since=now;
#ifdef NET634
    if(!transfer634)return -1;
    U len=writing?txlen[index633]:sizeof rx;
    if(writing)memcpy(transfer634,tx[index633],len);
    pending=f->bulk(writing?out:in,0,0,writing?0x100:0x380,len,transfer634,0);
#else
    pending=writing?f->bulk(out,0,0,0x100,txlen[index633],tx[index633],0)
                   :f->bulk(in,0,0,0x380,sizeof rx,rx,0);
#endif
#ifdef NET653
    if(writing)submitted653(index633,pending!=0);
#endif
#ifdef NET667
    if(writing)submitted667(index633,pending!=0);
#endif
#ifdef NET662
#ifdef NET634
    submitted662(writing,index633,transfer634,len,pending!=0);
#else
    submitted662(writing,index633,writing?tx[index633]:rx,writing?txlen[index633]:sizeof rx,pending!=0);
#endif
#endif
    if(!pending){if(writing)writeError++;stop633();return -6;}
#ifdef NET640
    if(!writing)inSubmitted++;
#endif
    if(writing)submitted++;
#ifdef NET665
    if(!writing && !stop)step665();
#endif
    return 0;
#endif
}
