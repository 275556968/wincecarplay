/* Included in port.c only. 6.63 diagnostic-only: classify the IPv6 frames
 * that reach lwIP input after TCP accept (lw61PostV6In class). Zero protocol
 * or TX behaviour change. Never exports addresses, ports, sequence numbers,
 * keys or packet bytes - numeric class counts only. */
#include "link663_fields.h"
#if !defined(NET662) || !defined(NET661)
#error 6.63 requires 6.62 and 6.61
#endif
_Static_assert(LINK662_BASE + LINK662_COUNT <= LINK663_BASE, "6.63 stats overlap");

/* FirstK / KindMask class codes (1..12). KindMask uses bit (code-1). */
static unsigned link663[LINK663_COUNT];
static unsigned p663Pending, p663Class, p663Frag, p663Hop;

static void reset663(void) {
    memset(link663, 0, sizeof(link663));
    p663Pending = p663Class = p663Frag = p663Hop = 0;
}

static void beforeInput663(const u8_t *ip, unsigned pos, unsigned nh,
                           unsigned endpos, unsigned proto, unsigned wasAcc) {
    unsigned sawFrag = 0, sawHop = 0;
    p663Pending = 0;
    if (!wasAcc) return;
    if (proto == 0u || proto == 60u || proto == 43u || proto == 44u) {
        unsigned p = 40u, n = proto, steps = 0;
        while ((n == 0u || n == 60u || n == 43u || n == 44u) && steps < 4u) {
            if (n == 44u) sawFrag = 1u;
            else sawHop = 1u;
            if (p + 8u > endpos) break;
            unsigned span = (n == 44u) ? 8u : (8u * (1u + ip[p + 1u]));
            if (p + span > endpos) break;
            n = ip[p]; p += span; steps++;
        }
    }
    unsigned cat = 12u;
    if (sawFrag) cat = 10u;
    else if (nh == 6u) {
        if (endpos - pos >= 20u &&
            !memcmp(ip + 24, netif_ip6_addr(&iface, 0)->addr, 16) &&
            ip[pos + 2] == 0x1bu && ip[pos + 3] == 0x58u) cat = 1u;
        else cat = 2u;
    } else if (nh == 17u) {
        unsigned sp = 0, dp = 0;
        if (endpos - pos >= 4u) {
            sp = ((unsigned)ip[pos] << 8) | ip[pos + 1];
            dp = ((unsigned)ip[pos + 2] << 8) | ip[pos + 3];
        }
        cat = (sp == 5353u || dp == 5353u) ? 3u : 4u;
    } else if (nh == 58u) {
        unsigned kind = (endpos - pos >= 8u) ? ip[pos] : 0u;
        if (kind == 135u) cat = 5u;
        else if (kind == 130u || kind == 131u || kind == 132u || kind == 143u) cat = 6u;
        else if (kind == 133u) cat = 7u;
        else if (kind == 134u) cat = 8u;
        else cat = 9u;
    } else if (sawHop) cat = 11u;
    p663Pending = 1u; p663Class = cat; p663Frag = sawFrag; p663Hop = sawHop;
}

static void afterInput663(void) {
    if (!p663Pending) return;
    p663Pending = 0;
    if (link663[L663_P6] == 0u) link663[L663_FirstK] = p663Class;
    link663[L663_P6]++;
    if (p663Frag) link663[L663_Frag]++;
    if (p663Hop) link663[L663_Hop]++;
    switch (p663Class) {
        case 1u: link663[L663_Tcp7k]++; break;
        case 2u: link663[L663_TcpO]++; break;
        case 3u: link663[L663_Mdns]++; break;
        case 4u: link663[L663_UdpO]++; break;
        case 5u: link663[L663_Ns]++; break;
        case 6u: link663[L663_Mld]++; break;
        case 7u: link663[L663_Rs]++; break;
        case 8u: link663[L663_Ra]++; break;
        case 9u: link663[L663_IcmpO]++; break;
        case 10u: break;  /* Frag already counted */
        case 11u: break;  /* Hop already counted */
        default: link663[L663_Other]++; break;
    }
    link663[L663_KindMask] |= 1u << (p663Class - 1u);
    link663[L663_LastMs] = now652();
}
