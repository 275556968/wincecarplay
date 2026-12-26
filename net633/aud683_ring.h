#ifndef AUD683_RING_H
#define AUD683_RING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Lock-free SPSC shared-memory PCM ring for 6.83 wired CarPlay LPCM audio.
   Producer: IPUSB683.DLL (device.exe, after ChaCha20-Poly1305 open + BE16->LE16 swap).
   Consumer: IPSD683.EXE (user-mode waveOut mixer thread).
   Two independent channels: 0 = media (type 100 media), 1 = prompt (type 101 / non-media 100). */

#if defined(NET697) || defined(NEXT697)
#define AUD683_MAP      L"CEProbe_A4L_697_aud"
#define AUD683_MAGIC    0x41363937u
#elif defined(NET696) || defined(NEXT696)
#define AUD683_MAP      L"CEProbe_A4L_696_aud"
#define AUD683_MAGIC    0x41363936u
#elif defined(NET695) || defined(NEXT695)
#define AUD683_MAP      L"CEProbe_A4L_695_aud"
#define AUD683_MAGIC    0x41363935u
#elif defined(NET694) || defined(NEXT694)
#define AUD683_MAP      L"CEProbe_A4L_694_aud"
#define AUD683_MAGIC    0x41363934u
#elif defined(NET693) || defined(NEXT693)
#define AUD683_MAP      L"CEProbe_A4L_693_aud"
#define AUD683_MAGIC    0x41363933u
#elif defined(NET692) || defined(NEXT692)
#define AUD683_MAP      L"CEProbe_A4L_692_aud"
#define AUD683_MAGIC    0x41363932u
#elif defined(NET691) || defined(NEXT691)
#define AUD683_MAP      L"CEProbe_A4L_691_aud"
#define AUD683_MAGIC    0x41363931u
#elif defined(NET690) || defined(NEXT690)
#define AUD683_MAP      L"CEProbe_A4L_690_aud"
#define AUD683_MAGIC    0x41363930u
#elif defined(NET689) || defined(NEXT689)
#define AUD683_MAP      L"CEProbe_A4L_689_aud"
#define AUD683_MAGIC    0x41363839u
#elif defined(NET688) || defined(NEXT688)
#define AUD683_MAP      L"CEProbe_A4L_688_aud"
#define AUD683_MAGIC    0x41363838u
#elif defined(NET687) || defined(NEXT687)
#define AUD683_MAP      L"CEProbe_A4L_687_aud"
#define AUD683_MAGIC    0x41363837u
#elif defined(NET686) || defined(NEXT686)
#define AUD683_MAP      L"CEProbe_A4L_686_aud"
#define AUD683_MAGIC    0x41363836u
#elif defined(NET685) || defined(NEXT685)
#define AUD683_MAP      L"CEProbe_A4L_685_aud"
#define AUD683_MAGIC    0x41363835u
#elif defined(NET684) || defined(NEXT684)
#define AUD683_MAP      L"CEProbe_A4L_684_aud"
#define AUD683_MAGIC    0x41363834u
#else
#define AUD683_MAP      L"CEProbe_A4L_683_aud"
#define AUD683_MAGIC    0x41363833u
#endif
#define AUD683_SLOT_CAP 2048u
#define AUD683_MEDIA    0u
#define AUD683_PROMPT   1u
#if defined(NET689) || defined(NEXT689)
#define AUD683_MEDIA_SLOTS  128u
#else
#define AUD683_MEDIA_SLOTS  64u
#endif
#define AUD683_PROMPT_SLOTS 32u

typedef struct {
    volatile uint32_t len;
    volatile uint32_t rate;
    volatile uint32_t channels;
    uint8_t data[AUD683_SLOT_CAP];
} AudSlot683;

typedef struct {
    volatile uint32_t wr_seq;
    volatile uint32_t rd_seq;
    volatile uint32_t active;
    volatile uint32_t rate;
    volatile uint32_t channels;
    volatile uint32_t gen;
    volatile uint32_t pushed;
    volatile uint32_t dropped_full;
} AudChanHdr683;

typedef struct {
    volatile uint32_t magic;
    volatile uint32_t stop_flag;
    volatile uint32_t audio_enabled;
    volatile uint32_t reserved;
    AudChanHdr683 ch[2];
    AudSlot683 media[AUD683_MEDIA_SLOTS];
    AudSlot683 prompt[AUD683_PROMPT_SLOTS];
} AudRing683;

static inline void aud683_barrier(void) {
    __asm__ __volatile__("" ::: "memory");
}

static inline void aud683_wipe_mem(volatile void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static inline void aud683_wipe_payloads(AudRing683 *r) {
    uint32_t i;
    if (!r) return;
    for (i = 0; i < AUD683_MEDIA_SLOTS; i++) {
        r->media[i].len = 0;
        r->media[i].rate = 0;
        r->media[i].channels = 0;
        aud683_wipe_mem(r->media[i].data, sizeof(r->media[i].data));
    }
    for (i = 0; i < AUD683_PROMPT_SLOTS; i++) {
        r->prompt[i].len = 0;
        r->prompt[i].rate = 0;
        r->prompt[i].channels = 0;
        aud683_wipe_mem(r->prompt[i].data, sizeof(r->prompt[i].data));
    }
}

static inline uint32_t aud683_push(AudRing683 *r, uint32_t ch_idx,
                                   const uint8_t *pcm, uint32_t len,
                                   uint32_t rate, uint32_t channels) {
    AudChanHdr683 *h;
    AudSlot683 *slots;
    uint32_t cap, wr, rd;
    if (!r || r->magic != AUD683_MAGIC || r->stop_flag) return 0u;
    if (ch_idx > 1u || !pcm || len == 0u || len > AUD683_SLOT_CAP) return 0u;
    if (channels < 1u || channels > 2u || rate < 8000u || rate > 48000u) return 0u;
    h = &r->ch[ch_idx];
    cap = (ch_idx == AUD683_MEDIA) ? AUD683_MEDIA_SLOTS : AUD683_PROMPT_SLOTS;
    slots = (ch_idx == AUD683_MEDIA) ? r->media : r->prompt;
    wr = h->wr_seq;
    rd = h->rd_seq;
    if ((uint32_t)(wr - rd) >= cap) {
        h->dropped_full++;
        return 0u;
    }
    {
        AudSlot683 *sl = &slots[wr & (cap - 1u)];
        memcpy(sl->data, pcm, len);
        sl->len = len;
        sl->rate = rate;
        sl->channels = channels;
    }
    aud683_barrier();
    h->wr_seq = wr + 1u;
    h->pushed++;
    return 1u;
}

#endif
