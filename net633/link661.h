/* Included in port.c only. Diagnostic-only: zero protocol/TX behavior changes.
 * Timestamps use the pump clock now652(). Never stores addresses or packets. */
#include "link661_fields.h"
#if !defined(NET660) || !defined(NET652) || !defined(NET648)
#error 6.61 requires 6.60 peer-first baseline, pump clock and post-accept stats
#endif
_Static_assert(LINK660_BASE + LINK660_COUNT <= LINK661_BASE, "6.61 stats overlap");

/* Bit definitions for L661_Ns0F / L661_Ns1F */
#define N661_SEEN        (1u << 0)
#define N661_DST_SHIFT   1u  /* 2 bits: 0=other, 1=our-unicast, 2=our-solnode, 3=other-mcast */
#define N661_HOP_OK      (1u << 3)
#define N661_CODE_OK     (1u << 4)
#define N661_CSUM_OK     (1u << 5)
#define N661_OPTLEN_OK   (1u << 6)
#define N661_HAS_SLLA    (1u << 7)
#define N661_SLLA_LEN_OK (1u << 8)
#define N661_SLLA_EQ_ETH (1u << 9)
#define N661_HAS_OTHER   (1u << 10)
#define N661_PBUF_OK     (1u << 11)
#define N661_INPUT_OK    (1u << 12)
#define N661_NA_QUEUED   (1u << 13)
#define N661_NA_USB_OK   (1u << 14)
#define N661_NA_USB_FAIL (1u << 15)
#define N661_MULTI_FRAME (1u << 16)
#define N661_AFTER_SYN   (1u << 17)
#define N661_AFTER_ACC   (1u << 18)
#define N661_HAD_EXT     (1u << 19)
#define N661_NA_AMBIG    (1u << 20)

/* Bit definitions for L661_PostF */
#define P661_PRE_V6      (1u << 0)
#define P661_PRE_N6      (1u << 1)
#define P661_POST_V6     (1u << 2)
#define P661_POST_N6     (1u << 3)
#define P661_POST_TCPPAY (1u << 4)
#define P661_POST_APP    (1u << 5)
#define P661_POST_CLOSED (1u << 6)
#define P661_POST_TX     (1u << 7)
#define P661_ERR_SHIFT   8u  /* 4 bits: abs(first negative feed rc after accept), clamped 1..15 */
#define P661_DROP_SHIFT  12u /* 4 bits: first drop reason after accept (1..5) */

static unsigned link661[LINK661_COUNT];
static unsigned nsCount661;
static unsigned activeNs661; /* 0=none, 1=slot0, 2=slot1 */
static u8_t txTag661[8];     /* 0=none, 1=slot0 NA, 2=slot1 NA */

static void reset661(void) {
    memset(link661, 0, sizeof(link661));
    nsCount661 = 0;
    activeNs661 = 0;
    memset(txTag661, 0, sizeof(txTag661));
}

static void drop661(unsigned reason) {
    if (!accepted) return;
    link661[L661_PostInDrop]++;
    if (!((link661[L661_PostF] >> P661_DROP_SHIFT) & 0xfu)) {
        link661[L661_PostF] |= ((reason & 0xfu) << P661_DROP_SHIFT);
    }
}

static unsigned csum661_ok(const u8_t *ip, const u8_t *p, unsigned len) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 32; i += 2) {
        sum += ((unsigned)ip[8 + i] << 8) | ip[8 + i + 1];
    }
    sum += (len >> 16) & 0xffffu;
    sum += len & 0xffffu;
    sum += 58u;
    for (unsigned i = 0; i + 1 < len; i += 2) {
        sum += ((unsigned)p[i] << 8) | p[i + 1];
    }
    if (len & 1u) sum += (unsigned)p[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return ((~sum) & 0xffffu) == 0u;
}

static void nonip661(unsigned eth) {
    unsigned now = now652();
    if (!accepted) {
        link661[L661_PreN6Ms] = now;
        link661[L661_PostF] |= P661_PRE_N6;
    } else {
        if (!(link661[L661_PostF] & P661_POST_N6)) {
            link661[L661_PostN6Ms] = now;
            link661[L661_PostF] |= P661_POST_N6;
        }
        link661[L661_PostN6LMs] = now;
        if (eth != 0x0800u && eth != 0x0806u) drop661(5u);
    }
}

static void v6seen661(void) {
    unsigned now = now652();
    if (!accepted) {
        link661[L661_PreV6Ms] = now;
        link661[L661_PostF] |= P661_PRE_V6;
    } else {
        if (!(link661[L661_PostF] & P661_POST_V6)) {
            link661[L661_PostV6Ms] = now;
            link661[L661_PostF] |= P661_POST_V6;
        }
    }
}

static void beforeInput661(const u8_t *eth, const u8_t *ip, unsigned pos,
                           unsigned nh, const u8_t *p, unsigned len, unsigned blockCount) {
    activeNs661 = 0;
    if (nh == 6 && len >= 20 && accepted &&
        !memcmp(ip + 24, netif_ip6_addr(&iface, 0)->addr, 16) &&
        ((((unsigned)p[2] << 8) | p[3]) == 7000u)) {
        link661[L661_PostTcpRx]++;
        unsigned th = (p[12] >> 4) * 4u;
        if (th >= 20 && th <= len && len > th) {
            link661[L661_PostF] |= P661_POST_TCPPAY;
        }
    }
    if (nh != 58 || len < 24 || p[0] != 135) return;
    u8_t src_nz = 0;
    for (unsigned i = 0; i < 16; i++) src_nz |= ip[8 + i];
    if (!src_nz) return; /* DAD NS */
    const u8_t *our = (const u8_t *)netif_ip6_addr(&iface, 0)->addr;
    if (memcmp(p + 8, our, 16) != 0) return; /* NS not targeting our address */

    unsigned idx = nsCount661++;
    if (idx >= 2u) {
        link661[L661_NsMore]++;
        return;
    }
    unsigned base = idx == 0u ? L661_Ns0Ms : L661_Ns1Ms;
    unsigned f = N661_SEEN;
    unsigned dstClass = 0u;
    if (!memcmp(ip + 24, our, 16)) {
        dstClass = 1u;
    } else if (ip[24] == 0xff && ip[25] == 0x02 &&
               !(ip[26] | ip[27] | ip[28] | ip[29] | ip[30] | ip[31] | ip[32] | ip[33] | ip[34]) &&
               ip[35] == 0x01 && ip[36] == 0xff && !memcmp(ip + 37, our + 13, 3)) {
        dstClass = 2u;
    } else if (ip[24] == 0xff) {
        dstClass = 3u;
    }
    f |= (dstClass << N661_DST_SHIFT);
    if (ip[7] == 255u) f |= N661_HOP_OK;
    if (p[1] == 0u) f |= N661_CODE_OK;
    if (csum661_ok(ip, p, len)) f |= N661_CSUM_OK;
    if (blockCount > 1u) f |= N661_MULTI_FRAME;
    if (syn7000) f |= N661_AFTER_SYN;
    if (accepted) f |= N661_AFTER_ACC;
    if (pos > 40u) f |= N661_HAD_EXT;

    unsigned optOk = 1u, firstType = 0u, firstLen = 0u;
    unsigned off = 24u;
    while (off < len) {
        if (len - off < 2u) { optOk = 0u; break; }
        unsigned otype = p[off], olen = p[off + 1];
        if (!firstType && !firstLen) { firstType = otype; firstLen = olen; }
        if (olen == 0u || off + olen * 8u > len) {
            if (otype == 1u) f |= N661_HAS_SLLA;
            optOk = 0u;
            break;
        }
        if (otype == 1u) {
            f |= N661_HAS_SLLA;
            if (olen == 1u) {
                f |= N661_SLLA_LEN_OK;
                if (!memcmp(p + off + 2, eth + 6, 6)) f |= N661_SLLA_EQ_ETH;
            }
        } else {
            f |= N661_HAS_OTHER;
        }
        off += olen * 8u;
    }
    if (optOk) f |= N661_OPTLEN_OK;

    link661[base + 0] = now652();
    link661[base + 1] = f;
    link661[base + 2] = (len & 0xffffu) | ((firstType & 0xffu) << 24) | ((firstLen & 0xffu) << 16);
    link661[base + 3] = 0u;
    activeNs661 = idx + 1u;
}

static void queued661(unsigned slot, const u8_t *e, unsigned size) {
    if (slot < 8u) txTag661[slot] = 0u;
    if (!activeNs661) return;
    if (size < 62u || e[12] != 0x86 || e[13] != 0xdd) return;
    const u8_t *ip = e + 14;
    if (ip[6] == 58 && ip[40] == 136) {
        unsigned base = activeNs661 == 1u ? L661_Ns0Ms : L661_Ns1Ms;
        if (link661[base + 1] & N661_NA_QUEUED) {
            link661[base + 1] |= N661_NA_AMBIG;
        } else {
            link661[base + 1] |= N661_NA_QUEUED;
            if (slot < 8u) txTag661[slot] = (u8_t)activeNs661;
            else link661[base + 1] |= N661_NA_AMBIG;
        }
    }
}

static void afterInput661(unsigned pbufOk, unsigned inputOk, unsigned wasAcc) {
    if (activeNs661) {
        unsigned base = activeNs661 == 1u ? L661_Ns0Ms : L661_Ns1Ms;
        if (pbufOk) link661[base + 1] |= N661_PBUF_OK;
        if (inputOk) link661[base + 1] |= N661_INPUT_OK;
        activeNs661 = 0u;
    }
    if (wasAcc) {
        if (!pbufOk) drop661(3u);
        else if (!inputOk) drop661(4u);
        else link661[L661_PostV6In]++;
    }
}

static void completed661(unsigned slot, unsigned ok) {
    if (slot < 8u && txTag661[slot]) {
        unsigned tag = txTag661[slot];
        txTag661[slot] = 0u;
        unsigned base = tag == 1u ? L661_Ns0Ms : L661_Ns1Ms;
        if (ok) {
            link661[base + 1] |= N661_NA_USB_OK;
            link661[base + 3] = now652();
        } else {
            link661[base + 1] |= N661_NA_USB_FAIL;
        }
    }
    if (ok && accepted) {
        link661[L661_PostF] |= P661_POST_TX;
    }
}

static void feedErr661(int rc) {
    if (!accepted || rc >= 0) return;
    link661[L661_PostNcmErr]++;
    if (!((link661[L661_PostF] >> P661_ERR_SHIFT) & 0xfu)) {
        unsigned code = (unsigned)(-rc);
        if (code > 15u) code = 15u;
        link661[L661_PostF] |= (code << P661_ERR_SHIFT);
    }
}

static void appRecv661(unsigned bytes) {
    if (bytes > 0u) {
        link661[L661_PostAppRx]++;
        link661[L661_PostF] |= P661_POST_APP;
    } else if (accepted) {
        link661[L661_PostF] |= P661_POST_CLOSED;
    }
}

static void lost661(void) {
    if (accepted) link661[L661_PostF] |= P661_POST_CLOSED;
}
