#ifndef CMD678_H
#define CMD678_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bearssl.h"
#include "bplist676.h"
#include "cmd678_fields.h"

/* Pre-encoded Apple bplist00 matching nbt-android-auto cp_airplay.c:1977-1984
   and DiPlay AirPlayInfoPlist.kt:188-196 for main display UUID in info669_bplist.h:
   {"type":"updateViewArea","params":{"uuid":"e5f7a68d-7b0f-4305-984b-974f677a150b",
    "viewAreaIndex":0,"adjacentViewAreas":[],"animationDurationMillis":0}} */
static const uint8_t update_view_area_678_bplist[200] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd2,0x01,0x02,0x03,0x0b,0x56,0x70,0x61,
    0x72,0x61,0x6d,0x73,0x54,0x74,0x79,0x70,0x65,0xd4,0x04,0x05,0x06,0x07,0x08,0x09,
    0x0a,0x09,0x5f,0x10,0x11,0x61,0x64,0x6a,0x61,0x63,0x65,0x6e,0x74,0x56,0x69,0x65,
    0x77,0x41,0x72,0x65,0x61,0x73,0x5f,0x10,0x17,0x61,0x6e,0x69,0x6d,0x61,0x74,0x69,
    0x6f,0x6e,0x44,0x75,0x72,0x61,0x74,0x69,0x6f,0x6e,0x4d,0x69,0x6c,0x6c,0x69,0x73,
    0x54,0x75,0x75,0x69,0x64,0x5d,0x76,0x69,0x65,0x77,0x41,0x72,0x65,0x61,0x49,0x6e,
    0x64,0x65,0x78,0xa0,0x10,0x00,0x5f,0x10,0x24,0x65,0x35,0x66,0x37,0x61,0x36,0x38,
    0x64,0x2d,0x37,0x62,0x30,0x66,0x2d,0x34,0x33,0x30,0x35,0x2d,0x39,0x38,0x34,0x62,
    0x2d,0x39,0x37,0x34,0x66,0x36,0x37,0x37,0x61,0x31,0x35,0x30,0x62,0x5e,0x75,0x70,
    0x64,0x61,0x74,0x65,0x56,0x69,0x65,0x77,0x41,0x72,0x65,0x61,0x08,0x0d,0x14,0x19,
    0x22,0x36,0x50,0x55,0x63,0x64,0x66,0x8d,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x01,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0c,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9c
};

typedef enum {
    CMD678_PARSE_ERR = 0,
    CMD678_MODES_CHANGED = 1,
    CMD678_REQUEST_VIEW_AREA = 2,
    CMD678_DISABLE_BT = 3,
    CMD678_REQUEST_UI = 4,
    CMD678_OTHER = 5
} Cmd678Kind;

typedef struct {
    uint32_t st[C678_COUNT];
    uint8_t ev_write_key[32];
    uint64_t ev_write_nonce;
    uint32_t ev_cseq;
    uint8_t ev_key_ready;
    uint8_t ev_pending_view_area;
#ifdef NET680
    uint8_t ev_read_key[32];
    uint64_t ev_read_nonce;
    uint8_t ev_read_key_ready;
    uint8_t ev_in_buf[2048];
    size_t ev_in_len;
#endif
} Cmd678;

static inline void cmd678_wipe_mem(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static inline void cmd678_reset(Cmd678 *c) {
    cmd678_wipe_mem(c, sizeof(*c));
}

static inline void cmd678_set_ev_key(Cmd678 *c, const uint8_t key[32]) {
    memcpy(c->ev_write_key, key, 32);
    c->ev_write_nonce = 0;
    c->ev_cseq = 0;
    c->ev_key_ready = 1u;
    c->st[7] = 1u; /* EvKeyReady */
    c->st[0] |= C678_F_EV_KEY_READY;
}

static inline void cmd678_on_ev_accept(Cmd678 *c) {
    c->ev_write_nonce = 0;
    c->ev_cseq = 0;
    c->st[0] |= C678_F_EV_PCB_ACTIVE;
}

static inline void cmd678_on_ev_close(Cmd678 *c) {
    c->st[0] &= ~C678_F_EV_PCB_ACTIVE;
}

static inline Cmd678Kind cmd678_classify(const uint8_t *body, size_t len) {
    Bp676 bp;
    uint64_t type_idx = 0;
    if (!body || !bp676_init(&bp, body, len)) return CMD678_PARSE_ERR;
    if (!bp676_dict_get(&bp, bp.top_obj, "type", &type_idx)) return CMD678_PARSE_ERR;
    if (bp676_eq_ascii(&bp, type_idx, "modesChanged")) return CMD678_MODES_CHANGED;
    if (bp676_eq_ascii(&bp, type_idx, "requestViewArea")) return CMD678_REQUEST_VIEW_AREA;
    if (bp676_eq_ascii(&bp, type_idx, "disableBluetooth")) return CMD678_DISABLE_BT;
    if (bp676_eq_ascii(&bp, type_idx, "requestUI")) return CMD678_REQUEST_UI;
    return CMD678_OTHER;
}

static inline Cmd678Kind cmd678_record_ctrl(Cmd678 *c, const uint8_t *body, size_t len) {
    Cmd678Kind k = cmd678_classify(body, len);
    if (k == CMD678_MODES_CHANGED) c->st[1]++;
    else if (k == CMD678_REQUEST_VIEW_AREA) c->st[2]++;
    else if (k == CMD678_DISABLE_BT) c->st[3]++;
    else if (k == CMD678_REQUEST_UI) c->st[4]++;
    else if (k == CMD678_OTHER) c->st[5]++;
    else c->st[6]++;
    return k;
}

static inline size_t cmd678_put_u32(char *dst, uint32_t v) {
    char rev[12];
    size_t r = 0, w = 0;
    if (v == 0) { dst[0] = '0'; return 1; }
    while (v > 0 && r < sizeof(rev)) {
        rev[r++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (r > 0) dst[w++] = rev[--r];
    return w;
}

/* Build one HAP-encrypted RTSP POST /command (updateViewArea) frame for event channel 7001.
   Uses Events-Write-Encryption-Key and little-endian 64-bit counter nonce (0,0,0,0 + u64le). */
static inline size_t cmd678_seal_update_view_area(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    static const char hdr_a[] =
        "POST /command RTSP/1.0\r\n"
        "Content-Type: application/x-apple-binary-plist\r\n"
        "Content-Length: 200\r\n"
        "CSeq: ";
    static const char hdr_b[] = "\r\n\r\n";
    uint8_t plain[384];
    uint8_t nonce[12];
    uint8_t aad[2];
    uint8_t tag[16];
    size_t plen = 0;
    uint64_t ctr;
    int i;

    if (!c->ev_key_ready) return 0;
    c->ev_cseq++;
    memcpy(plain + plen, hdr_a, sizeof(hdr_a) - 1);
    plen += sizeof(hdr_a) - 1;
    plen += cmd678_put_u32((char *)(plain + plen), c->ev_cseq);
    memcpy(plain + plen, hdr_b, sizeof(hdr_b) - 1);
    plen += sizeof(hdr_b) - 1;
    memcpy(plain + plen, update_view_area_678_bplist, sizeof(update_view_area_678_bplist));
    plen += sizeof(update_view_area_678_bplist);

    if (plen > 1024u || 2u + plen + 16u > wire_cap) {
        cmd678_wipe_mem(plain, sizeof(plain));
        return 0;
    }
    aad[0] = (uint8_t)(plen & 0xffu);
    aad[1] = (uint8_t)((plen >> 8) & 0xffu);
    memset(nonce, 0, sizeof(nonce));
    ctr = c->ev_write_nonce++;
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((ctr >> (8 * i)) & 0xffu);

    wire[0] = aad[0];
    wire[1] = aad[1];
    memcpy(wire + 2, plain, plen);
    br_poly1305_ctmul32_run(c->ev_write_key, nonce, wire + 2, plen, aad, 2, tag, br_chacha20_ct_run, 1);
    memcpy(wire + 2 + plen, tag, 16);

    cmd678_wipe_mem(plain, sizeof(plain));
    cmd678_wipe_mem(nonce, sizeof(nonce));
    cmd678_wipe_mem(tag, sizeof(tag));
    return 2u + plen + 16u;
}

#ifdef NET680
/* Pre-encoded Apple bplist00: {"type":"forceKeyFrame"} (65 B) */
static const uint8_t force_key_frame_680_bplist[65] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd1,0x01,0x02,0x54,0x74,0x79,0x70,0x65,
    0x5d,0x66,0x6f,0x72,0x63,0x65,0x4b,0x65,0x79,0x46,0x72,0x61,0x6d,0x65,0x08,0x0b,
    0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x1e
};

static inline void cmd680_set_ev_read_key(Cmd678 *c, const uint8_t key[32]) {
    memcpy(c->ev_read_key, key, 32);
    c->ev_read_nonce = 0;
    c->ev_read_key_ready = 1u;
    c->ev_in_len = 0;
}

static inline size_t cmd680_seal_ev_frame(Cmd678 *c, const uint8_t *plain, size_t plen,
                                          uint8_t *wire, size_t wire_cap) {
    uint8_t nonce[12], aad[2], tag[16];
    uint64_t ctr;
    int i;
    if (!c->ev_key_ready || plen == 0 || plen > 1024u || 2u + plen + 16u > wire_cap) return 0;
    aad[0] = (uint8_t)(plen & 0xffu);
    aad[1] = (uint8_t)((plen >> 8) & 0xffu);
    memset(nonce, 0, sizeof(nonce));
    ctr = c->ev_write_nonce++;
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((ctr >> (8 * i)) & 0xffu);
    wire[0] = aad[0];
    wire[1] = aad[1];
    memcpy(wire + 2, plain, plen);
    br_poly1305_ctmul32_run(c->ev_write_key, nonce, wire + 2, plen, aad, 2, tag, br_chacha20_ct_run, 1);
    memcpy(wire + 2 + plen, tag, 16);
    cmd678_wipe_mem(nonce, sizeof(nonce));
    cmd678_wipe_mem(tag, sizeof(tag));
    return 2u + plen + 16u;
}

static inline size_t cmd680_seal_force_key_frame(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    static const char hdr_a[] =
        "POST /command RTSP/1.0\r\n"
        "Content-Type: application/x-apple-binary-plist\r\n"
        "Content-Length: 65\r\n"
        "CSeq: ";
    static const char hdr_b[] = "\r\n\r\n";
    uint8_t plain[224];
    size_t plen = 0, wn;
    if (!c->ev_key_ready) return 0;
    c->ev_cseq++;
    memcpy(plain + plen, hdr_a, sizeof(hdr_a) - 1);
    plen += sizeof(hdr_a) - 1;
    plen += cmd678_put_u32((char *)(plain + plen), c->ev_cseq);
    memcpy(plain + plen, hdr_b, sizeof(hdr_b) - 1);
    plen += sizeof(hdr_b) - 1;
    memcpy(plain + plen, force_key_frame_680_bplist, sizeof(force_key_frame_680_bplist));
    plen += sizeof(force_key_frame_680_bplist);
    wn = cmd680_seal_ev_frame(c, plain, plen, wire, wire_cap);
    cmd678_wipe_mem(plain, sizeof(plain));
    return wn;
}

static inline int cmd680_ci_eq_prefix(const uint8_t *p, size_t n, const char *lit) {
    size_t i = 0;
    while (lit[i]) {
        uint8_t a, b;
        if (i >= n) return 0;
        a = p[i]; b = (uint8_t)lit[i];
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
        if (a != b) return 0;
        i++;
    }
    return 1;
}

/* Decrypt incoming HAP event-channel frames on port 7001.
   If peer sends a POST/GET RTSP request on 7001, emit a HAP-encrypted 200 OK with matching CSeq. */
static inline size_t cmd680_on_ev_rx(Cmd678 *c, const uint8_t *in, size_t in_len,
                                     uint8_t *wire_out, size_t wire_cap) {
    size_t out_total = 0;
    if (!c->ev_read_key_ready || !in || in_len == 0) return 0;
    if (c->ev_in_len + in_len > sizeof(c->ev_in_buf)) {
        cmd678_wipe_mem(c->ev_in_buf, sizeof(c->ev_in_buf));
        c->ev_in_len = 0;
        return 0;
    }
    memcpy(c->ev_in_buf + c->ev_in_len, in, in_len);
    c->ev_in_len += in_len;

    while (c->ev_in_len >= 2u) {
        size_t blen = (size_t)c->ev_in_buf[0] | ((size_t)c->ev_in_buf[1] << 8);
        if (blen == 0u || blen > 1900u) {
            cmd678_wipe_mem(c->ev_in_buf, sizeof(c->ev_in_buf));
            c->ev_in_len = 0;
            break;
        }
        if (c->ev_in_len < 2u + blen + 16u) break;

        uint8_t nonce[12], tag_calc[16], diff = 0;
        uint64_t ctr = c->ev_read_nonce++;
        size_t i;
        memset(nonce, 0, sizeof(nonce));
        for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((ctr >> (8 * i)) & 0xffu);
        br_poly1305_ctmul32_run(c->ev_read_key, nonce, c->ev_in_buf + 2, blen,
                                c->ev_in_buf, 2, tag_calc, br_chacha20_ct_run, 0);
        for (i = 0; i < 16u; i++) diff |= (uint8_t)(tag_calc[i] ^ c->ev_in_buf[2 + blen + i]);
        if (diff == 0u) {
            const uint8_t *pt = c->ev_in_buf + 2;
            if ((blen >= 5u && !memcmp(pt, "POST ", 5)) || (blen >= 4u && !memcmp(pt, "GET ", 4))) {
                uint32_t cseq = 0;
                size_t pos = 0;
                while (pos < blen) {
                    size_t eol = pos;
                    while (eol < blen && pt[eol] != '\r' && pt[eol] != '\n') eol++;
                    if (cmd680_ci_eq_prefix(pt + pos, eol - pos, "cseq:")) {
                        size_t vp = pos + 5;
                        while (vp < eol && (pt[vp] == ' ' || pt[vp] == '\t')) vp++;
                        while (vp < eol && pt[vp] >= '0' && pt[vp] <= '9') {
                            cseq = cseq * 10u + (uint32_t)(pt[vp] - '0');
                            vp++;
                        }
                    }
                    pos = eol;
                    while (pos < blen && (pt[pos] == '\r' || pt[pos] == '\n')) pos++;
                }
                if (c->ev_key_ready && wire_out && out_total < wire_cap) {
                    static const char r_a[] = "RTSP/1.0 200 OK\r\nCSeq: ";
                    static const char r_b[] = "\r\nContent-Length: 0\r\n\r\n";
                    uint8_t resp[96];
                    size_t rlen = 0, wn;
                    memcpy(resp + rlen, r_a, sizeof(r_a) - 1); rlen += sizeof(r_a) - 1;
                    rlen += cmd678_put_u32((char *)(resp + rlen), cseq);
                    memcpy(resp + rlen, r_b, sizeof(r_b) - 1); rlen += sizeof(r_b) - 1;
                    wn = cmd680_seal_ev_frame(c, resp, rlen, wire_out + out_total, wire_cap - out_total);
                    out_total += wn;
                    cmd678_wipe_mem(resp, sizeof(resp));
                }
            }
        }
        cmd678_wipe_mem(nonce, sizeof(nonce));
        cmd678_wipe_mem(tag_calc, sizeof(tag_calc));
        size_t fsize = 2u + blen + 16u;
        cmd678_wipe_mem(c->ev_in_buf, fsize);
        if (c->ev_in_len > fsize) memmove(c->ev_in_buf, c->ev_in_buf + fsize, c->ev_in_len - fsize);
        c->ev_in_len -= fsize;
    }
    return out_total;
}
#endif

#ifdef NET683
/* Pre-encoded Apple bplist00: {"type":"setNightMode","params":{"nightMode":true}} (91 B) */
static const uint8_t set_night_mode_true_683_bplist[91] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd2,0x01,0x02,0x03,0x06,0x56,0x70,0x61,
    0x72,0x61,0x6d,0x73,0x54,0x74,0x79,0x70,0x65,0xd1,0x04,0x05,0x59,0x6e,0x69,0x67,
    0x68,0x74,0x4d,0x6f,0x64,0x65,0x09,0x5c,0x73,0x65,0x74,0x4e,0x69,0x67,0x68,0x74,
    0x4d,0x6f,0x64,0x65,0x08,0x0d,0x14,0x19,0x1c,0x26,0x27,0x00,0x00,0x00,0x00,0x00,
    0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34
};
/* Pre-encoded Apple bplist00: {"type":"setNightMode","params":{"nightMode":false}} (91 B) */
static const uint8_t set_night_mode_false_683_bplist[91] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd2,0x01,0x02,0x03,0x06,0x56,0x70,0x61,
    0x72,0x61,0x6d,0x73,0x54,0x74,0x79,0x70,0x65,0xd1,0x04,0x05,0x59,0x6e,0x69,0x67,
    0x68,0x74,0x4d,0x6f,0x64,0x65,0x08,0x5c,0x73,0x65,0x74,0x4e,0x69,0x67,0x68,0x74,
    0x4d,0x6f,0x64,0x65,0x08,0x0d,0x14,0x19,0x1c,0x26,0x27,0x00,0x00,0x00,0x00,0x00,
    0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34
};
static inline size_t cmd683_seal_night_mode(Cmd678 *c, int night, uint8_t *wire, size_t wire_cap) {
    static const char hdr_a[] =
        "POST /command RTSP/1.0\r\n"
        "Content-Type: application/x-apple-binary-plist\r\n"
        "Content-Length: 91\r\n"
        "CSeq: ";
    static const char hdr_b[] = "\r\n\r\n";
    uint8_t plain[256];
    size_t plen = 0, wn;
    const uint8_t *body = night ? set_night_mode_true_683_bplist : set_night_mode_false_683_bplist;
    if (!c->ev_key_ready) return 0;
    c->ev_cseq++;
    memcpy(plain + plen, hdr_a, sizeof(hdr_a) - 1); plen += sizeof(hdr_a) - 1;
    plen += cmd678_put_u32((char *)(plain + plen), c->ev_cseq);
    memcpy(plain + plen, hdr_b, sizeof(hdr_b) - 1); plen += sizeof(hdr_b) - 1;
    memcpy(plain + plen, body, 91u); plen += 91u;
    wn = cmd680_seal_ev_frame(c, plain, plen, wire, wire_cap);
    cmd678_wipe_mem(plain, sizeof(plain));
    return wn;
}
#endif

#ifdef NET684
#ifdef NET688
#include "cmd688_bplist.h"
#endif
#ifdef NET686
#include "cmd686_bplist.h"
#endif
/* Pre-encoded Apple bplist00:
   {"params":{"uuid":"e5f7a68d-7b0f-4305-984b-974f677a150b"},"type":"forceKeyFrame"} (125 B)
   Matches DiPlay AirPlaySession.kt:283 and info684_bplist main display UUID. */
static const uint8_t force_key_frame_uuid_684_bplist[125] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd2,0x01,0x02,0x03,0x06,0x56,0x70,0x61,
    0x72,0x61,0x6d,0x73,0x54,0x74,0x79,0x70,0x65,0xd1,0x04,0x05,0x54,0x75,0x75,0x69,
    0x64,0x5f,0x10,0x24,0x65,0x35,0x66,0x37,0x61,0x36,0x38,0x64,0x2d,0x37,0x62,0x30,
    0x66,0x2d,0x34,0x33,0x30,0x35,0x2d,0x39,0x38,0x34,0x62,0x2d,0x39,0x37,0x34,0x66,
    0x36,0x37,0x37,0x61,0x31,0x35,0x30,0x62,0x5d,0x66,0x6f,0x72,0x63,0x65,0x4b,0x65,
    0x79,0x46,0x72,0x61,0x6d,0x65,0x08,0x0d,0x14,0x19,0x1c,0x21,0x48,0x00,0x00,0x00,
    0x00,0x00,0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x56
};

/* Pre-encoded Apple bplist00:
   {"params":{"resources":[{"resourceID":2,"transferType":2}]},"type":"changeModes"} (126 B)
   Matches WinXPlay carplay/core/receiver.cpp:440-456 releasing mainAudio to iPhone. */
static const uint8_t change_modes_audio_684_bplist[126] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd2,0x01,0x02,0x03,0x0a,0x56,0x70,0x61,
    0x72,0x61,0x6d,0x73,0x54,0x74,0x79,0x70,0x65,0xd1,0x04,0x05,0x59,0x72,0x65,0x73,
    0x6f,0x75,0x72,0x63,0x65,0x73,0xa1,0x06,0xd2,0x07,0x08,0x09,0x09,0x5a,0x72,0x65,
    0x73,0x6f,0x75,0x72,0x63,0x65,0x49,0x44,0x5c,0x74,0x72,0x61,0x6e,0x73,0x66,0x65,
    0x72,0x54,0x79,0x70,0x65,0x10,0x02,0x5b,0x63,0x68,0x61,0x6e,0x67,0x65,0x4d,0x6f,
    0x64,0x65,0x73,0x08,0x0d,0x14,0x19,0x1c,0x26,0x28,0x2d,0x38,0x45,0x47,0x00,0x00,
    0x00,0x00,0x00,0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0b,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x53
};

static inline size_t cmd684_seal_bplist_cmd(Cmd678 *c, const uint8_t *body, size_t blen,
                                            uint8_t *wire, size_t wire_cap) {
    static const char hdr_a[] =
        "POST /command RTSP/1.0\r\n"
        "Content-Type: application/x-apple-binary-plist\r\n"
        "Content-Length: ";
    static const char hdr_b[] = "\r\nCSeq: ";
    static const char hdr_c[] = "\r\n\r\n";
#ifdef NET688
    uint8_t plain[512];
    size_t plen = 0, wn;
    if (!c->ev_key_ready || !body || blen == 0u || blen > 320u) return 0;
#else
    uint8_t plain[280];
    size_t plen = 0, wn;
    if (!c->ev_key_ready || !body || blen == 0u || blen > 160u) return 0;
#endif
    c->ev_cseq++;
    memcpy(plain + plen, hdr_a, sizeof(hdr_a) - 1); plen += sizeof(hdr_a) - 1;
    plen += cmd678_put_u32((char *)(plain + plen), (uint32_t)blen);
    memcpy(plain + plen, hdr_b, sizeof(hdr_b) - 1); plen += sizeof(hdr_b) - 1;
    plen += cmd678_put_u32((char *)(plain + plen), c->ev_cseq);
    memcpy(plain + plen, hdr_c, sizeof(hdr_c) - 1); plen += sizeof(hdr_c) - 1;
    memcpy(plain + plen, body, blen); plen += blen;
    wn = cmd680_seal_ev_frame(c, plain, plen, wire, wire_cap);
    cmd678_wipe_mem(plain, sizeof(plain));
    return wn;
}

static inline size_t cmd684_seal_force_key_frame_uuid(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    return cmd684_seal_bplist_cmd(c, force_key_frame_uuid_684_bplist,
                                  sizeof(force_key_frame_uuid_684_bplist), wire, wire_cap);
}

static inline size_t cmd684_seal_change_modes_audio(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    return cmd684_seal_bplist_cmd(c, change_modes_audio_684_bplist,
                                  sizeof(change_modes_audio_684_bplist), wire, wire_cap);
}
#ifdef NET686
/* 6.86 alternative: explicitly take MainAudio instead of releasing it. */
static inline size_t cmd686_seal_change_modes_audio_take(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    return cmd684_seal_bplist_cmd(c, change_modes_audio_take_686_bplist,
                                  sizeof(change_modes_audio_take_686_bplist), wire, wire_cap);
}
#endif

/* Return 1 if modesChanged params.resources[] reports resourceID==2 (mainAudio) owned by entity==1 (phone). */
static inline int cmd684_check_modes_audio_owner(const uint8_t *body, size_t len) {
    Bp676 bp;
    uint64_t params_idx = 0, res_idx = 0, cnt = 0, i;
    size_t off = 0, data_off = 0;
    if (!body || !bp676_init(&bp, body, len)) return 0;
    if (!bp676_dict_get(&bp, bp.top_obj, "params", &params_idx)) return 0;
    if (!bp676_dict_get(&bp, params_idx, "resources", &res_idx)) return 0;
    if (!bp676_obj_off(&bp, res_idx, &off)) return 0;
    if ((bp.buf[off] & 0xf0u) != 0xa0u) return 0;
    if (!bp676_read_len(&bp, off, &cnt, &data_off)) return 0;
    if (cnt > 32u || data_off + (size_t)(cnt * bp.ref_sz) > bp.off_tbl) return 0;
    for (i = 0; i < cnt; i++) {
        uint64_t item_idx = bp676_be(bp.buf + data_off + (size_t)(i * bp.ref_sz), bp.ref_sz);
        uint64_t id_idx = 0, ent_idx = 0, id_val = 0, ent_val = 0;
        if (bp676_dict_get(&bp, item_idx, "resourceID", &id_idx) &&
            bp676_read_uint(&bp, id_idx, &id_val) && id_val == 2u &&
            bp676_dict_get(&bp, item_idx, "entity", &ent_idx) &&
            bp676_read_uint(&bp, ent_idx, &ent_val) && ent_val == 1u) {
            return 1;
        }
    }
    return 0;
}
#ifdef NET687
/* Return entity value (clamped 1..15) for resourceID==2 (mainAudio) in modesChanged,
   or 0 if resourceID==2 is absent or unparseable. */
static inline uint32_t cmd687_get_modes_audio_entity(const uint8_t *body, size_t len) {
    Bp676 bp;
    uint64_t params_idx = 0, res_idx = 0, cnt = 0, i;
    size_t off = 0, data_off = 0;
    if (!body || !bp676_init(&bp, body, len)) return 0u;
    if (!bp676_dict_get(&bp, bp.top_obj, "params", &params_idx)) return 0u;
    if (!bp676_dict_get(&bp, params_idx, "resources", &res_idx)) return 0u;
    if (!bp676_obj_off(&bp, res_idx, &off)) return 0u;
    if ((bp.buf[off] & 0xf0u) != 0xa0u) return 0u;
    if (!bp676_read_len(&bp, off, &cnt, &data_off)) return 0u;
    if (cnt > 32u || data_off + (size_t)(cnt * bp.ref_sz) > bp.off_tbl) return 0u;
    for (i = 0; i < cnt; i++) {
        uint64_t item_idx = bp676_be(bp.buf + data_off + (size_t)(i * bp.ref_sz), bp.ref_sz);
        uint64_t id_idx = 0, ent_idx = 0, id_val = 0, ent_val = 0;
        if (bp676_dict_get(&bp, item_idx, "resourceID", &id_idx) &&
            bp676_read_uint(&bp, id_idx, &id_val) && id_val == 2u &&
            bp676_dict_get(&bp, item_idx, "entity", &ent_idx) &&
            bp676_read_uint(&bp, ent_idx, &ent_val)) {
            if (ent_val == 0u) return 0u;
            return ent_val > 15u ? 15u : (uint32_t)ent_val;
        }
    }
    return 0u;
}
#ifdef NET688
static inline size_t cmd688_seal_request_ui(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    return cmd684_seal_bplist_cmd(c, request_ui_688_bplist,
                                  sizeof(request_ui_688_bplist), wire, wire_cap);
}
static inline size_t cmd688_seal_take_screen(Cmd678 *c, uint8_t *wire, size_t wire_cap) {
    return cmd684_seal_bplist_cmd(c, take_screen_688_bplist,
                                  sizeof(take_screen_688_bplist), wire, wire_cap);
}
#endif
#endif
#endif

#endif
