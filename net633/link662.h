/* Included in port.c only. Diagnostic-only: zero protocol/TX behavior changes.
 * Pure in-memory verification of SYN-ACK integrity, USB IN re-arm gap and ACK
 * classification from first target SYN until accept or half-open expiry.
 * Never exports addresses, ports, sequence numbers, keys or packet bytes. */
#include "link662_fields.h"
#if !defined(NET661) || !defined(NET660) || !defined(NET652)
#error 6.62 requires 6.61, 6.60 and 6.52 pump clock
#endif
_Static_assert(LINK661_BASE + LINK661_COUNT <= LINK662_BASE, "6.62 stats overlap");

/* Bit definitions for L662_Sa0F / Sa1F / Sa2F */
#define S662_QUEUED      (1u << 0)
#define S662_SUB_OK      (1u << 1)
#define S662_USB_OK      (1u << 2)
#define S662_USB_FAIL    (1u << 3)
#define S662_ETH_OK      (1u << 4)
#define S662_IP_OK       (1u << 5)
#define S662_PORT_OK     (1u << 6)
#define S662_ACK_OK      (1u << 7)
#define S662_CSUM_OK     (1u << 8)
#define S662_NCM_OK      (1u << 9)
#define S662_RETX_SAME   (1u << 10)
#define S662_IN_REARM_OK (1u << 11)
#define S662_Q2S_SHIFT   12u /* 8 bits: submit - queue ms (clamped 255) */
#define S662_GAP_SHIFT   20u /* 8 bits: next IN submit - USB OUT done ms (clamped 255) */
#define S662_PAD_SHIFT   28u /* 4 bits: 0=normal, 1=512B pad added, 2=len anomaly */

/* Bit definitions for L662_AckF */
#define A662_SYN_SEEN        (1u << 0)
#define A662_WIN_ACC         (1u << 1)
#define A662_WIN_GONE        (1u << 2)
#define A662_CAND_SEEN       (1u << 3)
#define A662_CAND_WRONG_TUP  (1u << 4)
#define A662_CAND_WRONG_SEQ  (1u << 5)
#define A662_CAND_BAD_CSUM   (1u << 6)
#define A662_CAND_INPUT_OK   (1u << 7)
#define A662_CAND_AFTER_GONE (1u << 8)
#define A662_SYN_RETX        (1u << 9)
#define A662_RST_SEEN        (1u << 10)
#define A662_FIN_SEEN        (1u << 11)
#define A662_SA_OVERFLOW     (1u << 12)
#define A662_GAP_SA0         (1u << 13)
#define A662_GAP_SA1         (1u << 14)
#define A662_GAP_SA2         (1u << 15)

static unsigned link662[LINK662_COUNT];
static u8_t synMac662[6], synIp662[16];
static unsigned synPort662, synSeq662;
static unsigned sa0Isn662, sa0TcpLen662, sa0Win662, sa0Have662;
static unsigned saCount662, winActive662, winEnded662;
static u8_t txSaSlot662[8]; /* 0=none, 1=Sa0, 2=Sa1, 3=Sa2 */
static unsigned saQMs662[3];
static unsigned waitIn662;      /* 1 if waiting for USB IN re-arm inside SYN window */
static unsigned waitInSince662; /* now652() when previous transfer finished */
static unsigned waitInSa662;    /* 0=none, 1..3=which Sa just finished */
static unsigned pendingAckIn662;/* 1 if current frame is a fully matched valid ACK */

static unsigned rd16le662(const u8_t *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static unsigned rd32be662(const u8_t *p) {
    return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 8) | p[3];
}

static unsigned tcpCsum662_ok(const u8_t *ip, const u8_t *tcp, unsigned len) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 32; i += 2) {
        sum += ((unsigned)ip[8 + i] << 8) | ip[8 + i + 1];
    }
    sum += (len >> 16) & 0xffffu;
    sum += len & 0xffffu;
    sum += 6u;
    for (unsigned i = 0; i + 1 < len; i += 2) {
        sum += ((unsigned)tcp[i] << 8) | tcp[i + 1];
    }
    if (len & 1u) sum += (unsigned)tcp[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return ((~sum) & 0xffffu) == 0u;
}

static void incField662(unsigned idx, unsigned shift, unsigned mask) {
    unsigned v = (link662[idx] >> shift) & mask;
    if (v < mask) {
        link662[idx] = (link662[idx] & ~(mask << shift)) | ((v + 1u) << shift);
    }
}

static void reset662(void) {
    memset(link662, 0, sizeof(link662));
    memset(synMac662, 0, sizeof(synMac662));
    memset(synIp662, 0, sizeof(synIp662));
    synPort662 = synSeq662 = 0;
    sa0Isn662 = sa0TcpLen662 = sa0Win662 = sa0Have662 = 0;
    saCount662 = winActive662 = winEnded662 = 0;
    memset(txSaSlot662, 0, sizeof(txSaSlot662));
    memset(saQMs662, 0, sizeof(saQMs662));
    waitIn662 = waitInSince662 = waitInSa662 = pendingAckIn662 = 0;
}

static void clearSecret662(void) {
    memset(synMac662, 0, sizeof(synMac662));
    memset(synIp662, 0, sizeof(synIp662));
    synPort662 = synSeq662 = sa0Isn662 = sa0TcpLen662 = sa0Win662 = 0;
}

static void closeWin662(unsigned flag) {
    if (!winActive662) return;
    winActive662 = 0;
    winEnded662 = 1;
    link662[L662_WinMs] = now652();
    link662[L662_AckF] |= flag;
}

static void checkHalfOpen662(void) {
    if (!winActive662 || accepted) return;
    /* Check if SYN_RCVD PCB is still active after we have queued at least one SYN-ACK. */
    if (!saCount662) return;
    unsigned hasSynRcvd = 0;
    for (const struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next) {
        if (p->local_port == 7000 && IP_IS_V6(&p->local_ip) && p->state == SYN_RCVD) {
            hasSynRcvd = 1;
            break;
        }
    }
    if (!hasSynRcvd) {
        closeWin662(A662_WIN_GONE);
    }
}

static void nonip662(void) {
    if (winActive662) incField662(L662_RxCat, 8u, 0xffu);
}

static void beforeInput662(const u8_t *eth, const u8_t *ip, unsigned pos,
                           unsigned nh, const u8_t *p, unsigned len) {
    pendingAckIn662 = 0;
    const u8_t *our = (const u8_t *)netif_ip6_addr(&iface, 0)->addr;
    unsigned isTargetSyn = 0;
    if (nh == 6 && len >= 20) {
        unsigned th = (p[12] >> 4) * 4u;
        if (th >= 20 && th <= len && (p[13] & 0x17u) == 2u &&
            !memcmp(ip + 24, our, 16) && ((((unsigned)p[2] << 8) | p[3]) == 7000u)) {
            isTargetSyn = 1;
        }
    }
    if (isTargetSyn && !(link662[L662_AckF] & A662_SYN_SEEN)) {
        memcpy(synMac662, eth + 6, 6);
        memcpy(synIp662, ip + 8, 16);
        synPort662 = ((unsigned)p[0] << 8) | p[1];
        synSeq662 = rd32be662(p + 4);
        link662[L662_AckF] |= A662_SYN_SEEN;
        winActive662 = 1;
        return;
    }
    if (!winActive662) {
        /* Detect late ACK arriving after half-open already expired. */
        if ((link662[L662_AckF] & A662_WIN_GONE) && !accepted && nh == 6 && len >= 20) {
            unsigned th = (p[12] >> 4) * 4u;
            if (th >= 20 && th <= len && (p[13] & 0x16u) == 0x10u) {
                link662[L662_AckF] |= A662_CAND_AFTER_GONE;
            }
        }
        return;
    }

    /* Inside SYN window (after first target SYN, before accept or expiry). */
    incField662(L662_RxCat, 0u, 0xffu);
    if (nh == 58) incField662(L662_RxCat, 16u, 0xffu);
    else if (nh != 6) incField662(L662_RxCat, 24u, 0xffu);

    if (nh != 6 || len < 20) return;
    link662[L662_TcpAny]++;
    if (pos > 40u) incField662(L662_TcpFlg, 16u, 0xffu);
    unsigned th = (p[12] >> 4) * 4u;
    if (th < 20 || th > len) return;

    unsigned sport = ((unsigned)p[0] << 8) | p[1];
    unsigned dport = ((unsigned)p[2] << 8) | p[3];
    unsigned flags = p[13];
    unsigned tupMatch = (dport == 7000u && sport == synPort662 &&
                         !memcmp(ip + 24, our, 16) && !memcmp(ip + 8, synIp662, 16));
    if (tupMatch) {
        link662[L662_TcpMatch]++;
        link662[L662_TcpFlg] |= (flags & 0xffu);
        if ((flags & 0x17u) == 2u) link662[L662_AckF] |= A662_SYN_RETX;
        if (flags & 0x04u) link662[L662_AckF] |= A662_RST_SEEN;
        if (flags & 0x01u) link662[L662_AckF] |= A662_FIN_SEEN;
    } else {
        link662[L662_TcpFlg] |= ((flags & 0xffu) << 8);
    }

    if ((flags & 0x16u) == 0x10u) {
        link662[L662_AckCand]++;
        if (!(link662[L662_AckF] & A662_CAND_SEEN)) {
            link662[L662_AckF] |= A662_CAND_SEEN;
            link662[L662_AckMs] = now652();
        }
        if (!tupMatch) {
            link662[L662_AckF] |= A662_CAND_WRONG_TUP;
            return;
        }
        unsigned seqOk = (rd32be662(p + 4) == (synSeq662 + 1u));
        unsigned ackOk = (!sa0Have662 || rd32be662(p + 8) == (sa0Isn662 + 1u));
        unsigned csumOk = tcpCsum662_ok(ip, p, len);
        if (!seqOk || !ackOk) link662[L662_AckF] |= A662_CAND_WRONG_SEQ;
        if (!csumOk) link662[L662_AckF] |= A662_CAND_BAD_CSUM;
        if (seqOk && ackOk && csumOk) pendingAckIn662 = 1;
    }
}

static void afterInput662(unsigned inputOk) {
    if (pendingAckIn662) {
        if (inputOk) {
            link662[L662_AckIn]++;
            link662[L662_AckF] |= A662_CAND_INPUT_OK;
        }
        pendingAckIn662 = 0;
    }
}

static void accept662(void) {
    closeWin662(A662_WIN_ACC);
}

static void queued662(unsigned slot, const u8_t *e, unsigned size) {
    if (slot < 8u) txSaSlot662[slot] = 0u;
    if (!winActive662) return;
    if (size < 74u || e[12] != 0x86 || e[13] != 0xdd) return;
    const u8_t *ip = e + 14;
    if (ip[6] != 6 || (ip[53] & 0x17u) != 0x12u) return;

    incField662(L662_OutCnt, 0u, 0xffu);
    unsigned idx = saCount662++;
    if (idx >= 3u) {
        link662[L662_AckF] |= A662_SA_OVERFLOW;
        return;
    }
    if (slot < 8u) txSaSlot662[slot] = (u8_t)(idx + 1u);
    saQMs662[idx] = now652();
    link662[L662_Sa0F + idx] |= S662_QUEUED;
}

static void verifySaBuf662(unsigned idx, const u8_t *buf, unsigned totalLen) {
    unsigned f = link662[L662_Sa0F + idx];
    unsigned ncmOk = 0, padKind = 2u;
    if (totalLen >= 104u && !memcmp(buf, "NCMH", 4) && rd16le662(buf + 4) == 12u &&
        rd16le662(buf + 10) == 12u && !memcmp(buf + 12, "NCM0", 4) && rd16le662(buf + 16) == 16u) {
        unsigned blkLen = rd16le662(buf + 8);
        unsigned dgOff = rd16le662(buf + 20);
        unsigned dgLen = rd16le662(buf + 22);
        unsigned padOk = (blkLen == totalLen && (blkLen % 512u) != 0u);
        unsigned padAdded = (blkLen + 1u == totalLen && (blkLen % 512u) == 0u && buf[blkLen] == 0u);
        if ((padOk || padAdded) && dgOff == 30u && dgOff + dgLen == blkLen && dgLen >= 74u) {
            ncmOk = 1u;
            padKind = padAdded ? 1u : 0u;
        }
    }
    if (ncmOk) f |= S662_NCM_OK;
    f = (f & ~(0xfu << S662_PAD_SHIFT)) | ((padKind & 0xfu) << S662_PAD_SHIFT);

    if (ncmOk) {
        const u8_t *eth = buf + 30;
        unsigned dgLen = rd16le662(buf + 22);
        const u8_t *ip = eth + 14;
        const u8_t *our = (const u8_t *)netif_ip6_addr(&iface, 0)->addr;
        unsigned plen = ((unsigned)ip[4] << 8) | ip[5];
        if (!memcmp(eth, synMac662, 6) && !memcmp(eth + 6, hardware, 6) &&
            eth[12] == 0x86 && eth[13] == 0xdd) {
            f |= S662_ETH_OK;
        }
        if ((ip[0] >> 4) == 6 && ip[6] == 6 && plen == dgLen - 54u && plen >= 20u &&
            !memcmp(ip + 8, our, 16) && !memcmp(ip + 24, synIp662, 16)) {
            f |= S662_IP_OK;
        }
        if (dgLen >= 74u && plen <= dgLen - 54u && plen >= 20u) {
            const u8_t *tcp = ip + 40;
            unsigned sport = ((unsigned)tcp[0] << 8) | tcp[1];
            unsigned dport = ((unsigned)tcp[2] << 8) | tcp[3];
            unsigned isn = rd32be662(tcp + 4);
            unsigned ackn = rd32be662(tcp + 8);
            unsigned win = ((unsigned)tcp[14] << 8) | tcp[15];
            if (sport == 7000u && dport == synPort662) f |= S662_PORT_OK;
            if ((tcp[13] & 0x17u) == 0x12u && ackn == (synSeq662 + 1u)) f |= S662_ACK_OK;
            if (tcpCsum662_ok(ip, tcp, plen)) f |= S662_CSUM_OK;
            if (!sa0Have662 && idx == 0u) {
                sa0Isn662 = isn;
                sa0TcpLen662 = plen;
                sa0Win662 = win;
                sa0Have662 = 1u;
                f |= S662_RETX_SAME;
            } else if (sa0Have662 && isn == sa0Isn662 && plen == sa0TcpLen662 && win == sa0Win662 &&
                       (f & (S662_ETH_OK | S662_IP_OK | S662_PORT_OK | S662_ACK_OK | S662_CSUM_OK | S662_NCM_OK)) ==
                            (S662_ETH_OK | S662_IP_OK | S662_PORT_OK | S662_ACK_OK | S662_CSUM_OK | S662_NCM_OK)) {
                f |= S662_RETX_SAME;
            }
        }
    }
    link662[L662_Sa0F + idx] = f;
}

static void submitted662(unsigned writingNow, unsigned slot, const u8_t *buf, unsigned len, unsigned ok) {
    unsigned now = now652();
    if (!writingNow) {
        if (ok && waitIn662) {
            unsigned gap = now >= waitInSince662 ? (now - waitInSince662) : 0u;
            if (gap > link662[L662_InGapMax]) link662[L662_InGapMax] = gap;
            if (waitInSa662 >= 1u && waitInSa662 <= 3u) {
                unsigned idx = waitInSa662 - 1u;
                unsigned clamped = gap > 255u ? 255u : gap;
                link662[L662_Sa0F + idx] |= S662_IN_REARM_OK;
                link662[L662_Sa0F + idx] = (link662[L662_Sa0F + idx] & ~(0xffu << S662_GAP_SHIFT)) | (clamped << S662_GAP_SHIFT);
                if (gap > 0u) link662[L662_AckF] |= (A662_GAP_SA0 << idx);
            }
            waitIn662 = 0u;
            waitInSa662 = 0u;
        }
        return;
    }
    if (slot < 8u && txSaSlot662[slot]) {
        unsigned idx = txSaSlot662[slot] - 1u;
        if (idx < 3u) {
            verifySaBuf662(idx, buf, len);
            if (ok) {
                incField662(L662_OutCnt, 8u, 0xffu);
                unsigned dt = now >= saQMs662[idx] ? (now - saQMs662[idx]) : 0u;
                if (dt > 255u) dt = 255u;
                link662[L662_Sa0F + idx] |= S662_SUB_OK;
                link662[L662_Sa0F + idx] = (link662[L662_Sa0F + idx] & ~(0xffu << S662_Q2S_SHIFT)) | (dt << S662_Q2S_SHIFT);
            }
        }
    }
}

static void completed662(unsigned writingNow, unsigned slot, unsigned ok, unsigned count) {
    unsigned now = now652();
    if (!writingNow) {
        if (winActive662) {
            if (ok) {
                incField662(L662_InCnt, 0u, 0xfffu);
                if (count > 0u) incField662(L662_InCnt, 22u, 0x3ffu);
            } else {
                incField662(L662_InCnt, 12u, 0x3ffu);
            }
            waitIn662 = 1u;
            waitInSince662 = now;
            waitInSa662 = 0u;
        }
        return;
    }
    unsigned tag = (slot < 8u) ? txSaSlot662[slot] : 0u;
    if (slot < 8u) txSaSlot662[slot] = 0u;
    if (tag >= 1u && tag <= 3u) {
        unsigned idx = tag - 1u;
        if (ok) {
            incField662(L662_OutCnt, 16u, 0xffu);
            link662[L662_Sa0F + idx] |= S662_USB_OK;
            if (idx == 2u) link662[L662_Sa2Ms] = now;
        } else {
            link662[L662_Sa0F + idx] |= S662_USB_FAIL;
        }
        if (winActive662) {
            waitIn662 = 1u;
            waitInSince662 = now;
            waitInSa662 = tag;
        }
    } else if (winActive662) {
        if (ok) incField662(L662_OutCnt, 24u, 0xffu);
        waitIn662 = 1u;
        waitInSince662 = now;
        waitInSa662 = 0u;
    }
}

static void feedErr662(int rc) {
    if (winActive662 && rc < 0) incField662(L662_TcpFlg, 24u, 0xffu);
}

static void tick662(void) {
    checkHalfOpen662();
}
