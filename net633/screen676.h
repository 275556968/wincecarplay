#ifndef SCREEN676_H
#define SCREEN676_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bearssl_block.h"
#include "bearssl_hash.h"
#include "screen676_fields.h"
#ifdef NET680
#include "vid680_ring.h"
#elif defined(NET679)
#include "vid679_ring.h"
#endif

/* Maximum single screen message body assembled in RAM for ChaCha20-Poly1305 verification.
   800x480 CarPlay IDR frames are typically 15-80 KB; 256 KB covers keyframes safely in .bss. */
#define SCR676_MAX_BODY (256u * 1024u)

static void scr676_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* --- Pure-memory screen ChaCha20-Poly1305 decryption & H.264 NAL verifier --- */
typedef struct {
    uint8_t key[32];
    uint8_t hdr[128];
    uint32_t hdr_have;
    uint32_t body_expected;
    uint32_t body_have;
    uint32_t op;
    uint32_t too_big_cur;
    uint64_t frame_counter;
    uintptr_t active_conn;
    uint32_t key_ready;
    uint32_t v[D676_COUNT];
#ifdef NET680
    VidRing680 *vid_ring;
#elif defined(NET679)
    VidRing679 *vid_ring;
#endif
} Scr676;

static uint8_t scr676_body_buf[SCR676_MAX_BODY];

static void scr676_reset_conn(Scr676 *d) {
    d->hdr_have = 0;
    d->body_expected = 0;
    d->body_have = 0;
    d->op = 0;
    d->too_big_cur = 0;
    d->frame_counter = 0;
    scr676_wipe(d->hdr, sizeof(d->hdr));
    scr676_wipe(scr676_body_buf, sizeof(scr676_body_buf));
}

static void scr676_reset(Scr676 *d) {
#ifdef NET680
    VidRing680 *saved_ring = d->vid_ring;
#elif defined(NET679)
    VidRing679 *saved_ring = d->vid_ring;
#endif
    scr676_wipe(d->key, sizeof(d->key));
    memset(d, 0, sizeof(*d));
#if defined(NET680) || defined(NET679)
    d->vid_ring = saved_ring;
#endif
    d->v[6] = 4u; /* default NalLenSize = 4 until avcC updates it */
    scr676_wipe(scr676_body_buf, sizeof(scr676_body_buf));
}

static void scr676_set_key(Scr676 *d, const uint8_t key[32], uint32_t shared_ready, uint32_t conn_id_ok) {
    if (shared_ready) d->v[0] |= D676_F_SHARED_READY;
    if (conn_id_ok) {
        d->v[2] = 1u;
        d->v[0] |= D676_F_CONNID_FOUND;
    }
    if (key && shared_ready && conn_id_ok) {
        memcpy(d->key, key, 32);
        d->key_ready = 1u;
        d->v[1] = 1u;
        d->v[0] |= D676_F_KEY_DERIVED;
    }
}

static void scr676_on_accept(Scr676 *d, uintptr_t conn_id) {
    d->active_conn = conn_id;
    scr676_reset_conn(d);
}

static void scr676_parse_avcc(Scr676 *d, const uint8_t *b, uint32_t n) {
    const uint8_t *c = b;
    uint32_t cn = n, i, at, k;
    for (i = 0; i + 4u <= n; i++) {
        if (b[i] == 'a' && b[i + 1] == 'v' && b[i + 2] == 'c' && b[i + 3] == 'C') {
            c = b + i + 4u;
            cn = n - i - 4u;
            break;
        }
    }
    if (cn < 7u || c[0] != 1u) return;
    uint32_t nal_len = (uint32_t)(c[4] & 3u) + 1u;
    uint32_t sps_cnt = 0, pps_cnt = 0, sps_bytes = 0, pps_bytes = 0;
#if defined(NET680) || defined(NET679)
    const uint8_t *first_sps = 0, *first_pps = 0;
    uint32_t first_sps_len = 0, first_pps_len = 0;
#endif
    at = 5u;
    for (k = 0; k < 2u && at < cn; k++) {
        uint32_t cnt = (k == 0u) ? (uint32_t)(c[at] & 0x1fu) : (uint32_t)c[at];
        at++;
        for (i = 0; i < cnt && at + 2u <= cn; i++) {
            uint32_t l = ((uint32_t)c[at] << 8) | (uint32_t)c[at + 1u];
            at += 2u;
            if (at + l > cn) return;
            if (k == 0u) {
#if defined(NET680) || defined(NET679)
                if (!first_sps && l > 0u) { first_sps = c + at; first_sps_len = l; }
#endif
                sps_cnt++; sps_bytes += l;
            } else {
#if defined(NET680) || defined(NET679)
                if (!first_pps && l > 0u) { first_pps = c + at; first_pps_len = l; }
#endif
                pps_cnt++; pps_bytes += l;
            }
            at += l;
        }
    }
    if (sps_cnt > 0u && pps_cnt > 0u) {
        d->v[3] = 1u;             /* AvccOk */
        d->v[0] |= D676_F_AVCC_OK;
        d->v[4] = c[1];           /* Profile */
        d->v[5] = c[3];           /* Level */
        d->v[6] = nal_len;        /* NalLenSize */
        d->v[7] = sps_cnt;        /* SpsCount */
        d->v[8] = pps_cnt;        /* PpsCount */
        d->v[9] = sps_bytes;      /* SpsBytes */
        d->v[10] = pps_bytes;     /* PpsBytes */
#ifdef NET680
        if (d->vid_ring) vid680_store_sps_pps(d->vid_ring, first_sps, first_sps_len, first_pps, first_pps_len);
#elif defined(NET679)
        if (d->vid_ring) vid679_store_sps_pps(d->vid_ring, first_sps, first_sps_len, first_pps, first_pps_len);
#endif
    }
}

static void scr676_walk_nals(Scr676 *d, const uint8_t *p, uint32_t n) {
    uint32_t nls = d->v[6];
    uint32_t pos = 0, has_idr = 0, has_nonidr = 0, nal_cnt = 0;
    if (nls < 1u || nls > 4u) nls = 4u;
    if (n == 0u) {
        d->v[17]++;
        d->v[0] |= D676_F_NAL_ERR;
        return;
    }
    while (pos < n) {
        uint32_t l = 0, j;
        if (pos + nls > n) {
            d->v[17]++;
            d->v[0] |= D676_F_NAL_ERR;
            return;
        }
        for (j = 0; j < nls; j++) l = (l << 8) | (uint32_t)p[pos + j];
        pos += nls;
        if (l == 0u || pos + l > n) {
            d->v[17]++;
            d->v[0] |= D676_F_NAL_ERR;
            return;
        }
        uint8_t ntype = p[pos] & 0x1fu;
        if (ntype == 5u) has_idr = 1u;
        else if (ntype == 1u) has_nonidr = 1u;
        nal_cnt++;
        pos += l;
    }
    if (nal_cnt > 0u) {
        d->v[16]++; /* NalWalkOk */
        if (has_idr) {
            d->v[18]++; /* IdrFrames */
            d->v[0] |= D676_F_IDR_SEEN;
        } else if (has_nonidr) {
            d->v[19]++; /* NonIdrFrames */
            d->v[0] |= D676_F_NONIDR_SEEN;
        }
#ifdef NET680
        if (d->vid_ring) vid680_push_avcc(d->vid_ring, p, n, nls, has_idr);
#elif defined(NET679)
        if (d->vid_ring) vid679_push_avcc(d->vid_ring, p, n, nls, has_idr);
#endif
    } else {
        d->v[17]++;
        d->v[0] |= D676_F_NAL_ERR;
#ifdef NET684
        if (d->vid_ring) vid684_mark_gop_broken(d->vid_ring);
#endif
    }
}

static void scr676_finish_msg(Scr676 *d) {
    uint32_t sz = d->body_expected;
    uint32_t op = d->op;
    if (d->too_big_cur) {
        d->v[13]++; /* TooBig */
        d->v[0] |= D676_F_TOO_BIG;
#ifdef NET684
        if (op == 0u && d->vid_ring) vid684_mark_gop_broken(d->vid_ring);
#endif
        if (op == 0u && sz >= 16u) d->frame_counter++;
        return;
    }
    if (op == 1u) {
        scr676_parse_avcc(d, scr676_body_buf, sz);
        scr676_wipe(scr676_body_buf, sz);
        return;
    }
    if (op == 0u && sz >= 16u) {
        uint64_t ctr = d->frame_counter++;
        if (d->key_ready) {
            uint8_t nonce[12], tag_calc[16], diff = 0;
            uint32_t plain_len = sz - 16u, i;
            nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
            for (i = 0; i < 8u; i++) nonce[4u + i] = (uint8_t)((ctr >> (i * 8u)) & 0xffu);
            br_poly1305_ctmul32_run(d->key, nonce, scr676_body_buf, plain_len,
                                    d->hdr, 128u, tag_calc, br_chacha20_ct_run, 0);
            for (i = 0; i < 16u; i++) diff |= (uint8_t)(tag_calc[i] ^ scr676_body_buf[plain_len + i]);
            if (diff == 0u) {
                d->v[11]++; /* DecOk */
                d->v[0] |= D676_F_DEC_OK;
                d->v[14] += plain_len; /* PlainBytes */
                if (plain_len > d->v[15]) d->v[15] = plain_len; /* MaxFrameBytes */
                scr676_walk_nals(d, scr676_body_buf, plain_len);
            } else {
                d->v[12]++; /* DecFail */
                d->v[0] |= D676_F_DEC_FAIL;
#ifdef NET684
                if (d->vid_ring) vid684_mark_gop_broken(d->vid_ring);
#endif
            }
            scr676_wipe(tag_calc, sizeof(tag_calc));
            scr676_wipe(nonce, sizeof(nonce));
        }
        scr676_wipe(scr676_body_buf, sz);
    }
}

static void scr676_on_segment(Scr676 *d, uintptr_t conn_id, const uint8_t *buf, uint32_t len) {
    uint32_t pos = 0;
    if (!buf || len == 0u || conn_id != d->active_conn) return;
    while (pos < len) {
        if (d->hdr_have < 128u) {
            uint32_t take = 128u - d->hdr_have;
            if (take > len - pos) take = len - pos;
            memcpy(d->hdr + d->hdr_have, buf + pos, take);
            d->hdr_have += take;
            pos += take;
            if (d->hdr_have < 128u) break;
            d->body_expected = (uint32_t)d->hdr[0]
                             | ((uint32_t)d->hdr[1] << 8)
                             | ((uint32_t)d->hdr[2] << 16)
                             | ((uint32_t)d->hdr[3] << 24);
            d->op = d->hdr[4];
            d->body_have = 0;
            d->too_big_cur = (d->body_expected > SCR676_MAX_BODY) ? 1u : 0u;
            if (d->body_expected == 0u) {
                scr676_finish_msg(d);
                d->hdr_have = 0;
            }
        } else {
            uint32_t rem = d->body_expected - d->body_have;
            uint32_t take = (rem < len - pos) ? rem : (len - pos);
            if (!d->too_big_cur && (d->op == 0u || d->op == 1u)) {
                memcpy(scr676_body_buf + d->body_have, buf + pos, take);
            }
            d->body_have += take;
            pos += take;
            if (d->body_have >= d->body_expected) {
                scr676_finish_msg(d);
                d->hdr_have = 0;
                d->body_expected = 0;
                d->body_have = 0;
                d->too_big_cur = 0;
            }
        }
    }
}

#endif
