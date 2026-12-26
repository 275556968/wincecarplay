/* 6.63 post-accept IPv6 classification (first after accept, counts only).
 * Compact numeric fields; no addresses, ports, sequence numbers or bytes. */
#ifndef CEPROBE_LINK663_FIELDS_H
#define CEPROBE_LINK663_FIELDS_H
#define LINK663_BASE 390u
#define LINK663_ROW0(X) \
    X(P6) X(Tcp7k) X(TcpO) X(Mdns) X(UdpO) X(Ns) X(Mld) X(IcmpO)
#define LINK663_ROW1(X) \
    X(Rs) X(Ra) X(Frag) X(Hop) X(Other) X(FirstK) X(LastMs) X(KindMask)
#define LINK663_ENUM(k) L663_##k,
enum {
    LINK663_ROW0(LINK663_ENUM)
    LINK663_ROW1(LINK663_ENUM)
    LINK663_COUNT
};
#undef LINK663_ENUM
#endif
