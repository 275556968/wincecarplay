/* 6.56 Post-M4 exact delivery, CSeq/protocol/timeline, and /auth-setup readiness fields (zero PII). */
#ifndef CEPROBE_POSTM4_656_FIELDS_H
#define CEPROBE_POSTM4_656_FIELDS_H
#define POSTM4_656_BASE 266u
#define POSTM4_656_ROW0(X) \
    X(M1Cseq) X(M3Cseq) X(M5Cseq) X(PvM1Cseq) X(PvM3Cseq) X(PvM3Proto) X(PvM3BodyLen) X(PvM4RespLen) X(M3Ms) X(M5Ms) X(PvM1Ms) X(PvM3Ms)
#define POSTM4_656_ROW1(X) \
    X(RespCalls) X(RespWriteOk) X(RespWriteErr) X(RespOutErr) X(PvM4WriteOk) X(PvM4OutOk) X(PvM4SeqEnd) X(PvM4Acked) X(PvM4AckMs) X(TcpUnacked) X(TcpRcvWnd) X(AuthSetupSeen)
#define POSTM4_656_ENUM(k) P656_##k,
enum {
    POSTM4_656_ROW0(POSTM4_656_ENUM)
    POSTM4_656_ROW1(POSTM4_656_ENUM)
    POSTM4_656_COUNT
};
#undef POSTM4_656_ENUM
#endif
