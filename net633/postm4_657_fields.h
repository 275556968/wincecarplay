/* 6.57 Live TCP window/unacked, M6 wire ACK, NDP NS classification, and non-sensitive RTSP request header metadata (zero PII). */
#ifndef CEPROBE_POSTM4_657_FIELDS_H
#define CEPROBE_POSTM4_657_FIELDS_H
#define POSTM4_657_BASE 290u
#define POSTM4_657_ROW0(X) \
    X(M6SeqEnd) X(M6Acked) X(M6AckMs) X(LiveWndM4) X(LiveWndAck) X(LiveWndStop) X(LiveUnackStop) X(NsForUs) X(NsDad) X(NsOther) X(NaQueued) X(PostM4Rx)
#define POSTM4_657_ROW1(X) \
    X(M1Ct) X(M1Hkp) X(M1HdrCnt) X(M1HdrMask) X(PvM1Ct) X(PvM1Hkp) X(PvM1HdrMask) X(PvM3Ct) X(PvM3Hkp) X(PvM3HdrCnt) X(PvM3HdrMask) X(M6RespLen)
#define POSTM4_657_ENUM(k) P657_##k,
enum {
    POSTM4_657_ROW0(POSTM4_657_ENUM)
    POSTM4_657_ROW1(POSTM4_657_ENUM)
    POSTM4_657_COUNT
};
#undef POSTM4_657_ENUM
#endif
