#ifndef VID679_RING_H
#define VID679_RING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Lock-free SPSC shared memory ring for 6.79 decrypted H.264 Annex-B frames.
   Producer: IPUSB679.DLL (device.exe, after ChaCha20-Poly1305 tag check & NAL walk).
   Consumer: IPSD679.EXE (user-mode GUI process driving BHVidRenderer + BHSurfMgr + h264decdll). */

#define VID679_MAP L"CEProbe_A4L_679_vid"
#define VID679_MAGIC 0x56363739u
#define VID679_SLOTS 4u
#define VID679_SLOT_CAP (128u * 1024u)
#define VID679_SPS_CAP 64u
#define VID679_PPS_CAP 64u

#define VID679_SLOT_IDR 1u

typedef struct {
    volatile uint32_t len;
    volatile uint32_t flags;
    uint8_t data[VID679_SLOT_CAP];
} VidSlot679;

typedef struct {
    volatile uint32_t magic;
    volatile uint32_t wr_seq;
    volatile uint32_t rd_seq;
    volatile uint32_t stop_flag;
    volatile uint32_t sps_len;
    volatile uint32_t pps_len;
    volatile uint32_t pushed;
    volatile uint32_t dropped_full;
    volatile uint32_t dropped_big;
    volatile uint32_t bad_nal;
    uint8_t sps[VID679_SPS_CAP];
    uint8_t pps[VID679_PPS_CAP];
    VidSlot679 slot[VID679_SLOTS];
} VidRing679;

static inline void vid679_barrier(void) {
    __asm__ __volatile__("" ::: "memory");
}

static inline void vid679_wipe_mem(volatile void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static inline void vid679_wipe_payloads(VidRing679 *r) {
    uint32_t i;
    if (!r) return;
    vid679_wipe_mem(r->sps, sizeof(r->sps));
    vid679_wipe_mem(r->pps, sizeof(r->pps));
    for (i = 0; i < VID679_SLOTS; i++) {
        r->slot[i].len = 0;
        r->slot[i].flags = 0;
        vid679_wipe_mem(r->slot[i].data, sizeof(r->slot[i].data));
    }
}

static inline void vid679_store_sps_pps(VidRing679 *r, const uint8_t *sps, uint32_t sps_len,
                                 const uint8_t *pps, uint32_t pps_len) {
    if (!r || r->magic != VID679_MAGIC || r->stop_flag) return;
    if (sps && sps_len > 0u && sps_len <= VID679_SPS_CAP) {
        memcpy(r->sps, sps, sps_len);
        r->sps_len = sps_len;
    }
    if (pps && pps_len > 0u && pps_len <= VID679_PPS_CAP) {
        memcpy(r->pps, pps, pps_len);
        r->pps_len = pps_len;
    }
    vid679_barrier();
}

/* Convert AVCC length-prefixed NALUs into Annex-B (00 00 00 01) directly into the next ring slot.
   On IDR frames (or the very first pushed frame when SPS/PPS are cached), prepend SPS and PPS. */
static inline uint32_t vid679_push_avcc(VidRing679 *r, const uint8_t *plain, uint32_t plain_len,
                                 uint32_t nal_len_size, uint32_t is_idr) {
    uint32_t wr, rd, pos = 0, out = 0, nls = nal_len_size;
    VidSlot679 *sl;
    if (!r || !plain || plain_len == 0u) return 0u;
    if (r->magic != VID679_MAGIC || r->stop_flag) return 0u;
    if (nls < 1u || nls > 4u) nls = 4u;

    wr = r->wr_seq;
    rd = r->rd_seq;
    if ((uint32_t)(wr - rd) >= VID679_SLOTS) {
        r->dropped_full++;
        return 0u;
    }

    sl = &r->slot[wr & (VID679_SLOTS - 1u)];

    if ((is_idr || r->pushed == 0u) && r->sps_len > 0u && r->sps_len <= VID679_SPS_CAP &&
        r->pps_len > 0u && r->pps_len <= VID679_PPS_CAP) {
        uint32_t need = 4u + r->sps_len + 4u + r->pps_len;
        if (need > VID679_SLOT_CAP) {
            r->dropped_big++;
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
            return 0u;
        }
        for (j = 0; j < nls; j++) l = (l << 8) | (uint32_t)plain[pos + j];
        pos += nls;
        if (l == 0u || pos + l > plain_len) {
            r->bad_nal++;
            return 0u;
        }
        if (out + 4u + l > VID679_SLOT_CAP) {
            r->dropped_big++;
            return 0u;
        }
        sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 0u; sl->data[out++] = 1u;
        memcpy(sl->data + out, plain + pos, l);
        out += l;
        pos += l;
    }

    if (out == 0u) return 0u;
    sl->len = out;
    sl->flags = is_idr ? VID679_SLOT_IDR : 0u;
    vid679_barrier();
    r->wr_seq = wr + 1u;
    r->pushed++;
    return out;
}

#endif
