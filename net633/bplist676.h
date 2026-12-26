#ifndef BPLIST676_H
#define BPLIST676_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Freestanding 64-bit divide-by-10 (avoids __aeabi_uldivmod on ARMv4T). */
static inline uint32_t scr676_div10_u64(uint64_t *v) {
    uint64_t n = *v, q = 0;
    uint32_t r = 0;
    int i;
    for (i = 63; i >= 0; i--) {
        r = (r << 1) | (uint32_t)((n >> i) & 1u);
        if (r >= 10u) {
            r -= 10u;
            q |= ((uint64_t)1u << i);
        }
    }
    *v = q;
    return r;
}

/* Format "DataStream-Salt<unsigned 64-bit decimal>" without libc snprintf.
   Matches nbt-android-auto/src/carplay/cp_airplay.c:1765 and DiPlay CarPlayMediaEngine.kt:757. */
static inline size_t scr676_format_salt(char out[40], uint64_t conn_id) {
    static const char prefix[] = "DataStream-Salt";
    char rev[24];
    size_t r = 0, w = 0;
    memcpy(out, prefix, sizeof(prefix) - 1);
    w = sizeof(prefix) - 1;
    if (conn_id == 0) {
        out[w++] = '0';
    } else {
        while (conn_id > 0 && r < sizeof(rev)) {
            rev[r++] = (char)('0' + scr676_div10_u64(&conn_id));
        }
        while (r > 0) out[w++] = rev[--r];
    }
    out[w] = '\0';
    return w;
}

/* Minimal bounds-checked Apple bplist00 reader for SETUP #2 streamConnectionID. */
typedef struct {
    const uint8_t *buf;
    size_t len;
    uint8_t off_sz;
    uint8_t ref_sz;
    uint64_t num_obj;
    uint64_t top_obj;
    uint64_t off_tbl;
} Bp676;

static inline uint64_t bp676_be(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < n; i++) v = (v << 8) | (uint64_t)p[i];
    return v;
}

static inline int bp676_init(Bp676 *bp, const uint8_t *buf, size_t len) {
    if (!buf || len < 40 || memcmp(buf, "bplist00", 8) != 0) return 0;
    bp->buf = buf;
    bp->len = len;
    bp->off_sz = buf[len - 26];
    bp->ref_sz = buf[len - 25];
    bp->num_obj = bp676_be(buf + len - 24, 8);
    bp->top_obj = bp676_be(buf + len - 16, 8);
    bp->off_tbl = bp676_be(buf + len - 8, 8);
    if (bp->off_sz == 0 || bp->off_sz > 8 || bp->ref_sz == 0 || bp->ref_sz > 8) return 0;
    if (bp->num_obj == 0 || bp->num_obj > 65536u || bp->top_obj >= bp->num_obj) return 0;
    if (bp->off_tbl < 8 || bp->off_tbl >= len - 32) return 0;
    if (bp->num_obj * (uint64_t)bp->off_sz > (uint64_t)(len - 32u) - bp->off_tbl) return 0;
    return 1;
}

static inline int bp676_obj_off(const Bp676 *bp, uint64_t idx, size_t *out_off) {
    uint64_t tbl_pos, off;
    if (idx >= bp->num_obj) return 0;
    tbl_pos = bp->off_tbl + idx * bp->off_sz;
    if (tbl_pos + bp->off_sz > bp->len - 32) return 0;
    off = bp676_be(bp->buf + tbl_pos, bp->off_sz);
    if (off < 8 || off >= bp->off_tbl) return 0;
    *out_off = (size_t)off;
    return 1;
}

static inline int bp676_read_uint(const Bp676 *bp, uint64_t idx, uint64_t *out_val) {
    size_t off;
    uint8_t marker, pow2;
    size_t nbytes;
    if (!bp676_obj_off(bp, idx, &off)) return 0;
    marker = bp->buf[off];
    if ((marker & 0xf0u) != 0x10u) return 0;
    pow2 = marker & 0x0fu;
    if (pow2 > 4u) return 0;
    nbytes = (size_t)1u << pow2;
    if (off + 1u + nbytes > bp->off_tbl) return 0;
    if (nbytes <= 8u) {
        *out_val = bp676_be(bp->buf + off + 1u, nbytes);
    } else {
        *out_val = bp676_be(bp->buf + off + 1u + 8u, 8u);
    }
    return 1;
}

static inline int bp676_read_len(const Bp676 *bp, size_t off, uint64_t *out_cnt, size_t *out_data_off) {
    uint8_t low = bp->buf[off] & 0x0fu;
    if (low != 0x0fu) {
        *out_cnt = (uint64_t)low;
        *out_data_off = off + 1u;
        return 1;
    }
    if (off + 2u > bp->off_tbl) return 0;
    uint8_t int_m = bp->buf[off + 1u];
    if ((int_m & 0xf0u) != 0x10u) return 0;
    uint8_t pow2 = int_m & 0x0fu;
    if (pow2 > 3u) return 0;
    size_t nbytes = (size_t)1u << pow2;
    if (off + 2u + nbytes > bp->off_tbl) return 0;
    *out_cnt = bp676_be(bp->buf + off + 2u, nbytes);
    *out_data_off = off + 2u + nbytes;
    return 1;
}

static inline int bp676_eq_ascii(const Bp676 *bp, uint64_t idx, const char *lit) {
    size_t off, data_off;
    uint64_t cnt;
    size_t lit_len = strlen(lit);
    if (!bp676_obj_off(bp, idx, &off)) return 0;
    if ((bp->buf[off] & 0xf0u) != 0x50u) return 0;
    if (!bp676_read_len(bp, off, &cnt, &data_off)) return 0;
    if (cnt != (uint64_t)lit_len) return 0;
    if (data_off + lit_len > bp->off_tbl) return 0;
    return memcmp(bp->buf + data_off, lit, lit_len) == 0;
}

static inline int bp676_dict_get(const Bp676 *bp, uint64_t dict_idx, const char *key, uint64_t *out_val_idx) {
    size_t off, data_off;
    uint64_t cnt, i;
    if (!bp676_obj_off(bp, dict_idx, &off)) return 0;
    if ((bp->buf[off] & 0xf0u) != 0xd0u) return 0;
    if (!bp676_read_len(bp, off, &cnt, &data_off)) return 0;
    if (cnt > 256u) return 0;
    if (data_off + (size_t)(cnt * 2u * bp->ref_sz) > bp->off_tbl) return 0;
    for (i = 0; i < cnt; i++) {
        uint64_t k_idx = bp676_be(bp->buf + data_off + (size_t)(i * bp->ref_sz), bp->ref_sz);
        if (bp676_eq_ascii(bp, k_idx, key)) {
            *out_val_idx = bp676_be(bp->buf + data_off + (size_t)((cnt + i) * bp->ref_sz), bp->ref_sz);
            return 1;
        }
    }
    return 0;
}

static inline int bplist676_find_stream_conn_id(const uint8_t *buf, size_t len, uint32_t target_type, uint64_t *out_conn_id) {
    Bp676 bp;
    uint64_t streams_idx, cnt, i;
    size_t off, data_off;
    if (!out_conn_id || !bp676_init(&bp, buf, len)) return 0;
    if (!bp676_dict_get(&bp, bp.top_obj, "streams", &streams_idx)) return 0;
    if (!bp676_obj_off(&bp, streams_idx, &off)) return 0;
    if ((bp.buf[off] & 0xf0u) != 0xa0u) return 0;
    if (!bp676_read_len(&bp, off, &cnt, &data_off)) return 0;
    if (cnt > 64u) return 0;
    if (data_off + (size_t)(cnt * bp.ref_sz) > bp.off_tbl) return 0;
    for (i = 0; i < cnt; i++) {
        uint64_t item_idx = bp676_be(bp.buf + data_off + (size_t)(i * bp.ref_sz), bp.ref_sz);
        uint64_t type_idx = 0, type_val = 0, cid_idx = 0, cid_val = 0;
        if (!bp676_dict_get(&bp, item_idx, "type", &type_idx)) continue;
        if (!bp676_read_uint(&bp, type_idx, &type_val)) continue;
        if (type_val != (uint64_t)target_type) continue;
        if (!bp676_dict_get(&bp, item_idx, "streamConnectionID", &cid_idx)) return 0;
        if (!bp676_read_uint(&bp, cid_idx, &cid_val)) return 0;
        *out_conn_id = cid_val;
        return 1;
    }
    return 0;
}

#endif
