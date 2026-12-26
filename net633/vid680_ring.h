#ifndef VID680_RING_H
#define VID680_RING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Lock-free SPSC shared memory ring for 6.80 decrypted H.264 Annex-B frames.
   Producer: IPUSB680.DLL (device.exe, after ChaCha20-Poly1305 tag check & NAL walk).
   Consumer: IPSD680.EXE (user-mode GUI process driving BHVidRenderer + BHSurfMgr + h264decdll). */

#if defined(NET697) || defined(NEXT697)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_697_vid"
#define VID680_MAGIC 0x56363937u
#elif defined(NET696) || defined(NEXT696)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_696_vid"
#define VID680_MAGIC 0x56363936u
#elif defined(NET695) || defined(NEXT695)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_695_vid"
#define VID680_MAGIC 0x56363935u
#elif defined(NET694) || defined(NEXT694)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_694_vid"
#define VID680_MAGIC 0x56363934u
#elif defined(NET693) || defined(NEXT693)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_693_vid"
#define VID680_MAGIC 0x56363933u
#elif defined(NET692) || defined(NEXT692)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_692_vid"
#define VID680_MAGIC 0x56363932u
#elif defined(NET691) || defined(NEXT691)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_691_vid"
#define VID680_MAGIC 0x56363931u
#elif defined(NET690) || defined(NEXT690)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_690_vid"
#define VID680_MAGIC 0x56363930u
#elif defined(NET689) || defined(NEXT689)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_689_vid"
#define VID680_MAGIC 0x56363839u
#elif defined(NET688) || defined(NEXT688)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_688_vid"
#define VID680_MAGIC 0x56363838u
#elif defined(NET687) || defined(NEXT687)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_687_vid"
#define VID680_MAGIC 0x56363837u
#elif defined(NET686) || defined(NEXT686)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_686_vid"
#define VID680_MAGIC 0x56363836u
#elif defined(NET685) || defined(NEXT685)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_685_vid"
#define VID680_MAGIC 0x56363835u
#elif defined(NET684) || defined(NEXT684)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_684_vid"
#define VID680_MAGIC 0x56363834u
#elif defined(NET683) || defined(NEXT683)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_683_vid"
#define VID680_MAGIC 0x56363833u
#elif defined(NET682) || defined(NEXT682)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_682_vid"
#define VID680_MAGIC 0x56363832u
#elif defined(NET681) || defined(NEXT681)
#include "touch681.h"
#define VID680_MAP L"CEProbe_A4L_681_vid"
#define VID680_MAGIC 0x56363831u
#else
#define VID680_MAP L"CEProbe_A4L_680_vid"
#define VID680_MAGIC 0x56363830u
#endif
#if defined(NET689) || defined(NEXT689)
#define VID680_SLOTS 16u
#define VID680_SLOT_CAP (128u * 1024u)
#else
#define VID680_SLOTS 8u
#define VID680_SLOT_CAP (256u * 1024u)
#endif
#define VID680_SPS_CAP 128u
#define VID680_PPS_CAP 128u

#define VID680_SLOT_IDR 1u

typedef struct {
    volatile uint32_t len;
    volatile uint32_t flags;
    uint8_t data[VID680_SLOT_CAP];
} VidSlot680;

#if defined(NET683) || defined(NEXT683)
/* Pure-scalar 6.83 runtime config & UI/audio/async counters shared between
   IPSD683.EXE (writer for config/UI fields) and IPUSB683.DLL (reader for config).
   Zero pointers, zero keys, zero device IDs. */
typedef struct {
    volatile uint32_t permanentMode;
    volatile uint32_t audioEnabled;
    volatile uint32_t usbReadSize;
    volatile uint32_t nightModeReq;
    volatile uint32_t nightModeGen;
    volatile uint32_t asyncDecode;
    volatile uint32_t menuOpens;
    volatile uint32_t menuResumes;
    volatile uint32_t asyncDecOk;
    volatile uint32_t asyncDrops;
    volatile uint32_t waveOpenOk;
    volatile uint32_t waveOpenErr;
    volatile uint32_t waveBufsOut;
    volatile uint32_t waveUnderruns;
    volatile uint32_t audDuckEvents;
    volatile uint32_t reserved;
} Cfg683;
_Static_assert(sizeof(Cfg683) == 64u, "6.83 config ABI");
#endif

#if defined(NET684) || defined(NEXT684)
/* Pure-scalar 6.84 GOP-integrity, thread-priority, pairing-state & exit counters.
   Zero pointers, zero keys, zero device IDs. */
typedef struct {
    volatile uint32_t need_idr;
    volatile uint32_t force_kf_gen;
    volatile uint32_t gop_drops;
    volatile uint32_t skip_deblock;
    volatile uint32_t worker_prio_ok;
    volatile uint32_t aud_prio_ok;
    volatile uint32_t pair_saved;
    volatile uint32_t pair_fast_try;
    volatile uint32_t pair_fast_ok;
    volatile uint32_t pair_fallback;
    volatile uint32_t pair_wrote;
    volatile uint32_t pair_wiped;
    volatile uint32_t triple_tap_menu;
    volatile uint32_t swipe_menu;
    volatile uint32_t unplug_exits;
    volatile uint32_t reserved;
} Cfg684;
_Static_assert(sizeof(Cfg684) == 64u, "6.84 config ABI");
#endif

#if defined(NET687) || defined(NEXT687)
/* Pure-scalar 6.87 runtime video resolution & TCP backpressure config. */
typedef struct {
    volatile uint32_t video_res_mode; /* 0=800x480, 1=640x384, 2=480x288, 3=400x240 (6.93+) */
    volatile uint32_t tcp_bp_enabled; /* 1=enabled */
    volatile uint32_t reserved[14];
} Cfg687;
_Static_assert(sizeof(Cfg687) == 64u, "6.87 config ABI");
#endif

#if defined(NET688) || defined(NEXT688)
/* Pure-scalar 6.88 runtime audio profile, waveOut rate & config persistence status. */
typedef struct {
    volatile uint32_t audio_profile;  /* 0=CCPA wired PCM, 1=compat 48kHz 0xC3FC */
    volatile uint32_t wave_out_rate;  /* actual opened waveOut sample rate (48000 or 44100) */
    volatile uint32_t beep_count;
    volatile uint32_t beep_last_err;
    volatile uint32_t cfg_loaded;
    volatile uint32_t cfg_saved;
    volatile uint32_t direct_cfg6;
#if defined(NET693) || defined(NEXT693)
    volatile uint32_t dec_err_seq;
    volatile uint32_t periodic_kf_tx;
#if defined(NET695) || defined(NEXT695)
    volatile uint32_t resume_kf_seq;
    volatile uint32_t reserved[6];
#else
    volatile uint32_t reserved[7];
#endif
#else
    volatile uint32_t reserved[9];
#endif
} Cfg688;
_Static_assert(sizeof(Cfg688) == 64u, "6.88 config ABI");
#endif

typedef struct {
    volatile uint32_t magic;
    volatile uint32_t wr_seq;
    volatile uint32_t rd_seq;
    volatile uint32_t stop_flag;
    volatile uint32_t sps_len;
    volatile uint32_t pps_len;
    volatile uint32_t sps_gen;
    volatile uint32_t pushed;
    volatile uint32_t dropped_full;
    volatile uint32_t dropped_big;
    volatile uint32_t bad_nal;
    uint8_t sps[VID680_SPS_CAP];
    uint8_t pps[VID680_PPS_CAP];
    VidSlot680 slot[VID680_SLOTS];
#if defined(NET681) || defined(NEXT681)
    Touch681 input681;
#endif
#if defined(NET683) || defined(NEXT683)
    Cfg683 cfg683;
#endif
#if defined(NET684) || defined(NEXT684)
    Cfg684 cfg684;
#endif
#if defined(NET687) || defined(NEXT687)
    Cfg687 cfg687;
#endif
#if defined(NET688) || defined(NEXT688)
    Cfg688 cfg688;
#endif
} VidRing680;
#if defined(NET689) || defined(NEXT689)
_Static_assert(VID680_SLOTS==16 && VID680_SLOT_CAP==131072 && offsetof(VidRing680,input681)==2097580 && offsetof(VidRing680,cfg683)==2098772 && offsetof(VidRing680,cfg684)==2098836 && offsetof(VidRing680,cfg687)==2098900 && offsetof(VidRing680,cfg688)==2098964 && sizeof(VidRing680)==2099028,"6.89 video ABI");
#elif defined(NET688) || defined(NEXT688)
_Static_assert(VID680_SLOTS==8 && offsetof(VidRing680,input681)==2097516 && offsetof(VidRing680,cfg683)==2098708 && offsetof(VidRing680,cfg684)==2098772 && offsetof(VidRing680,cfg687)==2098836 && offsetof(VidRing680,cfg688)==2098900 && sizeof(VidRing680)==2098964,"6.88 video ABI");
#elif defined(NET687) || defined(NEXT687)
_Static_assert(VID680_SLOTS==8 && offsetof(VidRing680,input681)==2097516 && offsetof(VidRing680,cfg683)==2098708 && offsetof(VidRing680,cfg684)==2098772 && offsetof(VidRing680,cfg687)==2098836 && sizeof(VidRing680)==2098900,"6.87 video ABI");
#elif defined(NET684) || defined(NEXT684)
_Static_assert(VID680_SLOTS==8 && offsetof(VidRing680,input681)==2097516 && offsetof(VidRing680,cfg683)==2098708 && offsetof(VidRing680,cfg684)==2098772 && sizeof(VidRing680)==2098836,"6.84 video ABI");
#elif defined(NET683) || defined(NEXT683)
_Static_assert(VID680_SLOTS==8 && offsetof(VidRing680,input681)==2097516 && offsetof(VidRing680,cfg683)==2098708 && sizeof(VidRing680)==2098772,"6.83 video ABI");
#elif defined(NET681) || defined(NEXT681)
_Static_assert(VID680_SLOTS==8 && offsetof(VidRing680,input681)==2097516 && sizeof(VidRing680)==2098708,"6.81 video ABI");
#endif

static inline void vid680_barrier(void) {
    __asm__ __volatile__("" ::: "memory");
}

static inline void vid680_wipe_mem(volatile void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static inline void vid680_wipe_payloads(VidRing680 *r) {
    uint32_t i;
    if (!r) return;
    vid680_wipe_mem(r->sps, sizeof(r->sps));
    vid680_wipe_mem(r->pps, sizeof(r->pps));
    for (i = 0; i < VID680_SLOTS; i++) {
        r->slot[i].len = 0;
        r->slot[i].flags = 0;
        vid680_wipe_mem(r->slot[i].data, sizeof(r->slot[i].data));
    }
}

static inline void vid680_store_sps_pps(VidRing680 *r, const uint8_t *sps, uint32_t sps_len,
                                        const uint8_t *pps, uint32_t pps_len) {
    uint32_t changed = 0u;
    if (!r || r->magic != VID680_MAGIC || r->stop_flag) return;
    if (sps && sps_len > 0u && sps_len <= VID680_SPS_CAP) {
        if (r->sps_len != sps_len || memcmp(r->sps, sps, sps_len) != 0) changed = 1u;
        memcpy(r->sps, sps, sps_len);
        r->sps_len = sps_len;
    }
    if (pps && pps_len > 0u && pps_len <= VID680_PPS_CAP) {
        if (r->pps_len != pps_len || memcmp(r->pps, pps, pps_len) != 0) changed = 1u;
        memcpy(r->pps, pps, pps_len);
        r->pps_len = pps_len;
    }
    if (changed) {
        vid680_barrier();
        r->sps_gen++;
    }
    vid680_barrier();
}

/* Convert AVCC length-prefixed NALUs into Annex-B (00 00 00 01) directly into the next ring slot.
   On IDR frames (or the very first pushed frame when SPS/PPS are cached), prepend SPS and PPS
   only if the access unit does not already begin with an SPS NAL (type 7). */
#if defined(NET684) || defined(NEXT684)
/* Mark GOP broken so subsequent P-frames are skipped until a fresh IDR arrives,
   and request a rate-limited forceKeyFrame via the event channel. */
static inline void vid684_mark_gop_broken(VidRing680 *r) {
    if (!r || r->magic != VID680_MAGIC || r->stop_flag) return;
    if (!r->cfg684.need_idr) {
        r->cfg684.need_idr = 1u;
        r->cfg684.force_kf_gen++;
    }
    r->cfg684.gop_drops++;
}
#endif

static inline uint32_t vid680_push_avcc(VidRing680 *r, const uint8_t *plain, uint32_t plain_len,
                                        uint32_t nal_len_size, uint32_t is_idr) {
    uint32_t wr, rd, pos = 0, out = 0, nls = nal_len_size;
    uint32_t first_has_sps = 0u;
    VidSlot680 *sl;
    if (!r || !plain || plain_len == 0u) return 0u;
    if (r->magic != VID680_MAGIC || r->stop_flag) return 0u;
    if (nls < 1u || nls > 4u) nls = 4u;

#if defined(NET684) || defined(NEXT684)
    if (!is_idr && r->cfg684.need_idr) {
        r->cfg684.gop_drops++;
        return 0u;
    }
#endif

    wr = r->wr_seq;
    rd = r->rd_seq;
    if ((uint32_t)(wr - rd) >= VID680_SLOTS) {
        r->dropped_full++;
#if defined(NET684) || defined(NEXT684)
        vid684_mark_gop_broken(r);
#endif
        return 0u;
    }

    if (plain_len > nls) {
        uint32_t l0 = 0, j;
        for (j = 0; j < nls; j++) l0 = (l0 << 8) | (uint32_t)plain[j];
        if (l0 > 0u && nls + l0 <= plain_len && (plain[nls] & 0x1fu) == 7u) {
            first_has_sps = 1u;
        }
    }

    sl = &r->slot[wr & (VID680_SLOTS - 1u)];

    if ((is_idr || r->pushed == 0u) && !first_has_sps &&
        r->sps_len > 0u && r->sps_len <= VID680_SPS_CAP &&
        r->pps_len > 0u && r->pps_len <= VID680_PPS_CAP) {
        uint32_t need = 4u + r->sps_len + 4u + r->pps_len;
        if (need > VID680_SLOT_CAP) {
            r->dropped_big++;
#if defined(NET684) || defined(NEXT684)
            vid684_mark_gop_broken(r);
#endif
            return 0u;
        }
        sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 1u;
        memcpy(sl->data + out, r->sps, r->sps_len);
        out += r->sps_len;
        sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 1u;
        memcpy(sl->data + out, r->pps, r->pps_len);
        out += r->pps_len;
    }

    while (pos < plain_len) {
        uint32_t l = 0, j;
        if (pos + nls > plain_len) {
            r->bad_nal++;
#if defined(NET684) || defined(NEXT684)
            vid684_mark_gop_broken(r);
#endif
            return 0u;
        }
        for (j = 0; j < nls; j++) l = (l << 8) | (uint32_t)plain[pos + j];
        pos += nls;
        if (l == 0u || pos + l > plain_len) {
            r->bad_nal++;
#if defined(NET684) || defined(NEXT684)
            vid684_mark_gop_broken(r);
#endif
            return 0u;
        }
        if (out + 4u + l > VID680_SLOT_CAP) {
            r->dropped_big++;
#if defined(NET684) || defined(NEXT684)
            vid684_mark_gop_broken(r);
#endif
            return 0u;
        }
        sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 1u;
        memcpy(sl->data + out, plain + pos, l);
        out += l;
        pos += l;
    }

    if (out == 0u) return 0u;
    sl->len = out;
    sl->flags = is_idr ? VID680_SLOT_IDR : 0u;
#if defined(NET684) || defined(NEXT684)
    if (is_idr) r->cfg684.need_idr = 0u;
#endif
#if defined(NET681) || defined(NEXT681)
    {
        unsigned idx=wr&7u;
        Touch681 *t=&r->input681;
        t->at[idx]=t681_ms(t);
        t->scene[idx]=t->epoch;
        t->post[idx]=M681(t,WriteAt)!=0u;
    }
#endif
    vid680_barrier();
    r->wr_seq = wr + 1u;
    r->pushed++;
    return out;
}

#endif
