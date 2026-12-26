/* 6.58 60s interactive window, POST /auth-setup responder, post-M4 raw/plain probe, and extended non-sensitive RTSP header names (zero PII). */
#ifndef CEPROBE_POSTM4_658_FIELDS_H
#define CEPROBE_POSTM4_658_FIELDS_H
#define POSTM4_658_BASE 314u
#define POSTM4_658_ROW0(X) \
    X(M1Proto) X(PvM1Proto) X(M1HdrMask2) X(PvM1HdrMask2) X(PvM3HdrMask2) X(M1UnkHdrs) X(AuthSetupMode) X(AuthSetupResp) X(PostM4First2) X(PostM4Plain) X(PostM4BytesRaw) X(WindowMs)
#define POSTM4_658_ENUM(k) P658_##k,
enum {
    POSTM4_658_ROW0(POSTM4_658_ENUM)
    POSTM4_658_COUNT
};
#undef POSTM4_658_ENUM
#endif
