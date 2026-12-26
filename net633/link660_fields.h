/* 6.60 peer-first NCM. Scalar classifications, relative times and counts only. */
#ifndef CEPROBE_LINK660_FIELDS_H
#define CEPROBE_LINK660_FIELDS_H
#define LINK660_BASE 326u
#define LINK660_ROW0(X) \
    X(Mode) X(Skip) X(First6) X(First6Ms) X(DadMs) X(UsMs) X(NaQMs) X(NaFullMs) X(ArpMs) X(V4Ms) X(DhcpMs)
#define LINK660_ROW1(X) \
    X(PreSyn6) X(PreSynUs) X(PreSynNa) X(PreSynV4) X(PreSynArp) X(PreSynDhcp)
#define LINK660_ROW2(X) \
    X(SaQ) X(SaQMs) X(Sa2Ms) X(SaLastMs) X(AckSeen) X(AckMs) X(AckData) X(SaAtAck) X(SynAtAck) X(SaAtAccept) X(SynAtAccept)
#define LINK660_ENUM(k) L660_##k,
enum {
    LINK660_ROW0(LINK660_ENUM)
    LINK660_ROW1(LINK660_ENUM)
    LINK660_ROW2(LINK660_ENUM)
    LINK660_COUNT
};
#undef LINK660_ENUM
#endif
