#ifndef SETUP683_BPLIST_H
#define SETUP683_BPLIST_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bplist676.h"

/* 6.83 multi-stream SETUP #2 & TEARDOWN bplist parser + freestanding bplist00 encoder.
   Supports screen (110 -> TCP 7003), main audio (100 -> UDP 7004/7005),
   and alt prompt audio (101 -> UDP 7006/7007). */

#define SETUP683_MAX_STREAMS 8u

typedef struct {
    uint32_t type;
    uint32_t is_media;
    uint32_t has_cid;
    uint32_t has_fmt;
    uint64_t conn_id;
    uint64_t audio_format;
} Setup683ReqItem;

typedef struct {
    uint32_t count;
    Setup683ReqItem items[SETUP683_MAX_STREAMS];
} Setup683Req;

typedef struct {
    uint32_t type;
    uint32_t data_port;
    uint32_t ctrl_port;
    uint64_t conn_id;
#ifdef NET684
    uint32_t audio_buf_size;
#endif
} Setup683RespItem;

/* Match ref_repos/nbt-android-auto/src/carplay/cp_codec.c:19-35.
   Wired CarPlay LPCM bits: 2..11 (8/16/24/32/44.1 kHz mono/stereo), 14..15 (48 kHz mono/stereo). */
static inline int aud683_parse_lpcm_format(uint64_t fmt, uint32_t *out_rate, uint32_t *out_ch) {
    static const uint32_t rates[5] = { 8000u, 16000u, 24000u, 32000u, 44100u };
    int bit;
    for (bit = 0; bit < 64; bit++) {
        if ((fmt >> bit) & 1u) break;
    }
    if (bit >= 2 && bit <= 11) {
        if (out_rate) *out_rate = rates[(bit - 2) / 2];
        if (out_ch) *out_ch = (bit & 1) ? 2u : 1u;
        return 1;
    }
    if (bit == 14 || bit == 15) {
        if (out_rate) *out_rate = 48000u;
        if (out_ch) *out_ch = (bit == 15) ? 2u : 1u;
        return 1;
    }
    return 0;
}

static inline int setup683_parse_streams(const uint8_t *buf, size_t len, Setup683Req *out) {
    Bp676 bp;
    uint64_t streams_idx = 0, cnt = 0, i;
    size_t off = 0, data_off = 0;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!buf || !bp676_init(&bp, buf, len)) return 0;
    if (!bp676_dict_get(&bp, bp.top_obj, "streams", &streams_idx)) return 0;
    if (!bp676_obj_off(&bp, streams_idx, &off)) return 0;
    if ((bp.buf[off] & 0xf0u) != 0xa0u) return 0;
    if (!bp676_read_len(&bp, off, &cnt, &data_off)) return 0;
    if (cnt > 64u) return 0;
    if (data_off + (size_t)(cnt * bp.ref_sz) > bp.off_tbl) return 0;

    for (i = 0; i < cnt && out->count < SETUP683_MAX_STREAMS; i++) {
        uint64_t item_idx = bp676_be(bp.buf + data_off + (size_t)(i * bp.ref_sz), bp.ref_sz);
        uint64_t type_idx = 0, type_val = 0, cid_idx = 0, cid_val = 0;
        uint64_t fmt_idx = 0, fmt_val = 0, at_idx = 0;
        Setup683ReqItem *it;
        if (!bp676_dict_get(&bp, item_idx, "type", &type_idx)) continue;
        if (!bp676_read_uint(&bp, type_idx, &type_val)) continue;
        it = &out->items[out->count++];
        memset(it, 0, sizeof(*it));
        it->type = (uint32_t)type_val;
        if (bp676_dict_get(&bp, item_idx, "streamConnectionID", &cid_idx) &&
            bp676_read_uint(&bp, cid_idx, &cid_val)) {
            it->has_cid = 1u;
            it->conn_id = cid_val;
        }
        if (bp676_dict_get(&bp, item_idx, "audioFormat", &fmt_idx) &&
            bp676_read_uint(&bp, fmt_idx, &fmt_val)) {
            it->has_fmt = 1u;
            it->audio_format = fmt_val;
        }
        if (bp676_dict_get(&bp, item_idx, "audioType", &at_idx)) {
            it->is_media = bp676_eq_ascii(&bp, at_idx, "media") ? 1u : 0u;
        }
    }
    return out->count > 0u;
}

static inline void setup683_parse_teardown(const uint8_t *buf, size_t len,
                                           uint32_t *has_all, uint32_t *has_110,
                                           uint32_t *has_100, uint32_t *has_101) {
    Bp676 bp;
    uint64_t streams_idx = 0, cnt = 0, i;
    size_t off = 0, data_off = 0;
    *has_all = 0u;
    *has_110 = 0u;
    *has_100 = 0u;
    *has_101 = 0u;
    if (!buf || len == 0u || !bp676_init(&bp, buf, len)) {
        *has_all = 1u;
        return;
    }
    if (!bp676_dict_get(&bp, bp.top_obj, "streams", &streams_idx)) {
        *has_all = 1u;
        return;
    }
    if (!bp676_obj_off(&bp, streams_idx, &off) || (bp.buf[off] & 0xf0u) != 0xa0u ||
        !bp676_read_len(&bp, off, &cnt, &data_off) || cnt == 0u || cnt > 64u ||
        data_off + (size_t)(cnt * bp.ref_sz) > bp.off_tbl) {
        *has_all = 1u;
        return;
    }
    for (i = 0; i < cnt; i++) {
        uint64_t item_idx = bp676_be(bp.buf + data_off + (size_t)(i * bp.ref_sz), bp.ref_sz);
        uint64_t type_idx = 0, type_val = 0;
        if (!bp676_dict_get(&bp, item_idx, "type", &type_idx)) continue;
        if (!bp676_read_uint(&bp, type_idx, &type_val)) continue;
        if (type_val == 110u) *has_110 = 1u;
        else if (type_val == 100u) *has_100 = 1u;
        else if (type_val == 101u) *has_101 = 1u;
    }
}

/* Minimal freestanding Apple bplist00 encoder for SETUP #2 reply:
   {"streams":[ ... ]}. Uses 1-byte refs and 2-byte offset table (plenty for <= 8 streams). */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    uint16_t offs[128];
    uint32_t nobj;
    int err;
} BpEnc683;

static inline uint32_t bpe683_begin(BpEnc683 *e) {
    if (e->nobj >= 128u) { e->err = 1; return 0u; }
    if (e->pos > 65535u) { e->err = 1; return 0u; }
    uint32_t id = e->nobj++;
    e->offs[id] = (uint16_t)e->pos;
    return id;
}

static inline void bpe683_bytes(BpEnc683 *e, const void *p, size_t n) {
    if (e->err || e->pos + n > e->cap) { e->err = 1; return; }
    memcpy(e->buf + e->pos, p, n);
    e->pos += n;
}

static inline void bpe683_u8(BpEnc683 *e, uint8_t v) {
    bpe683_bytes(e, &v, 1u);
}

static inline uint32_t bpe683_str(BpEnc683 *e, const char *s) {
    size_t n = strlen(s);
    uint32_t id = bpe683_begin(e);
    if (n < 15u) {
        bpe683_u8(e, (uint8_t)(0x50u | n));
    } else {
        bpe683_u8(e, 0x5fu);
        bpe683_u8(e, 0x10u);
        bpe683_u8(e, (uint8_t)n);
    }
    bpe683_bytes(e, s, n);
    return id;
}

static inline uint32_t bpe683_u64(BpEnc683 *e, uint64_t v) {
    uint32_t id = bpe683_begin(e);
    if (v <= 0xffu) {
        bpe683_u8(e, 0x10u);
        bpe683_u8(e, (uint8_t)v);
    } else if (v <= 0xffffu) {
        uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
        bpe683_u8(e, 0x11u);
        bpe683_bytes(e, b, 2u);
    } else if (v <= 0xffffffffu) {
        uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
        bpe683_u8(e, 0x12u);
        bpe683_bytes(e, b, 4u);
    } else {
        uint8_t b[8];
        int i;
        for (i = 0; i < 8; i++) b[i] = (uint8_t)(v >> ((7 - i) * 8));
        bpe683_u8(e, 0x13u);
        bpe683_bytes(e, b, 8u);
    }
    return id;
}

static inline size_t setup683_encode_reply(const Setup683RespItem *items, size_t count,
                                           uint8_t *out, size_t cap) {
    BpEnc683 e;
    uint32_t item_ids[SETUP683_MAX_STREAMS];
    uint32_t k_streams, k_type, k_dport, k_cport, k_cid;
    uint32_t arr_id, root_id, i;
    uint32_t have_audio = 0u;
    size_t tbl_off;
    uint8_t trailer[32];

    if (!out || count == 0u || count > SETUP683_MAX_STREAMS) return 0u;
    memset(&e, 0, sizeof(e));
    e.buf = out;
    e.cap = cap;
    bpe683_bytes(&e, "bplist00", 8u);

    for (i = 0; i < (uint32_t)count; i++) {
        if (items[i].ctrl_port != 0u) have_audio = 1u;
    }

    /* Emit top-level dict (object 0) last? Easier: reserve object 0 for root?
       In bplist00 topObject can be any index, so emit leaf objects first! */
    k_streams = bpe683_str(&e, "streams");
    k_type    = bpe683_str(&e, "type");
    k_dport   = bpe683_str(&e, "dataPort");
    k_cport   = have_audio ? bpe683_str(&e, "controlPort") : 0u;
    k_cid     = have_audio ? bpe683_str(&e, "streamConnectionID") : 0u;
#ifdef NET684
    uint32_t k_abuf = have_audio ? bpe683_str(&e, "audioBufferSize") : 0u;
#endif

    for (i = 0; i < (uint32_t)count; i++) {
        uint32_t v_type  = bpe683_u64(&e, items[i].type);
        uint32_t v_dport = bpe683_u64(&e, items[i].data_port);
        if (items[i].ctrl_port != 0u) {
            uint32_t v_cport = bpe683_u64(&e, items[i].ctrl_port);
            uint32_t v_cid   = bpe683_u64(&e, items[i].conn_id);
#ifdef NET684
            uint32_t v_abuf  = bpe683_u64(&e, items[i].audio_buf_size);
            item_ids[i] = bpe683_begin(&e);
            bpe683_u8(&e, 0xd5u);
            bpe683_u8(&e, (uint8_t)k_abuf);
            bpe683_u8(&e, (uint8_t)k_cport);
            bpe683_u8(&e, (uint8_t)k_dport);
            bpe683_u8(&e, (uint8_t)k_cid);
            bpe683_u8(&e, (uint8_t)k_type);
            bpe683_u8(&e, (uint8_t)v_abuf);
            bpe683_u8(&e, (uint8_t)v_cport);
            bpe683_u8(&e, (uint8_t)v_dport);
            bpe683_u8(&e, (uint8_t)v_cid);
            bpe683_u8(&e, (uint8_t)v_type);
#else
            item_ids[i] = bpe683_begin(&e);
            bpe683_u8(&e, 0xd4u);
            bpe683_u8(&e, (uint8_t)k_cport);
            bpe683_u8(&e, (uint8_t)k_dport);
            bpe683_u8(&e, (uint8_t)k_cid);
            bpe683_u8(&e, (uint8_t)k_type);
            bpe683_u8(&e, (uint8_t)v_cport);
            bpe683_u8(&e, (uint8_t)v_dport);
            bpe683_u8(&e, (uint8_t)v_cid);
            bpe683_u8(&e, (uint8_t)v_type);
#endif
        } else {
            item_ids[i] = bpe683_begin(&e);
            bpe683_u8(&e, 0xd2u);
            bpe683_u8(&e, (uint8_t)k_dport);
            bpe683_u8(&e, (uint8_t)k_type);
            bpe683_u8(&e, (uint8_t)v_dport);
            bpe683_u8(&e, (uint8_t)v_type);
        }
    }

    arr_id = bpe683_begin(&e);
    bpe683_u8(&e, (uint8_t)(0xa0u | (uint8_t)count));
    for (i = 0; i < (uint32_t)count; i++) bpe683_u8(&e, (uint8_t)item_ids[i]);

    root_id = bpe683_begin(&e);
    bpe683_u8(&e, 0xd1u);
    bpe683_u8(&e, (uint8_t)k_streams);
    bpe683_u8(&e, (uint8_t)arr_id);

    tbl_off = e.pos;
    for (i = 0; i < e.nobj; i++) {
        uint8_t o[2] = { (uint8_t)(e.offs[i] >> 8), (uint8_t)e.offs[i] };
        bpe683_bytes(&e, o, 2u);
    }

    memset(trailer, 0, sizeof(trailer));
    trailer[6] = 2u; /* offsetIntSize */
    trailer[7] = 1u; /* objectRefSize */
    trailer[12] = (uint8_t)(e.nobj >> 24);
    trailer[13] = (uint8_t)(e.nobj >> 16);
    trailer[14] = (uint8_t)(e.nobj >> 8);
    trailer[15] = (uint8_t)e.nobj;
    trailer[20] = (uint8_t)(root_id >> 24);
    trailer[21] = (uint8_t)(root_id >> 16);
    trailer[22] = (uint8_t)(root_id >> 8);
    trailer[23] = (uint8_t)root_id;
    trailer[28] = (uint8_t)(tbl_off >> 24);
    trailer[29] = (uint8_t)(tbl_off >> 16);
    trailer[30] = (uint8_t)(tbl_off >> 8);
    trailer[31] = (uint8_t)tbl_off;
    bpe683_bytes(&e, trailer, sizeof(trailer));

    return e.err ? 0u : e.pos;
}

#endif
