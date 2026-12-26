/* 6.70 PKCS#7 verbatim MFi-SAP + post-auth RTSP & Event/NTP/Screen port counters.
 * Numeric counts and byte lengths only. Zero credentials, keys, addresses or raw packets. */
#ifndef CEPROBE_POSTM4_670_FIELDS_H
#define CEPROBE_POSTM4_670_FIELDS_H
#define POSTM4_670_BASE 443u
#define POSTM4_670_ROW0(X) \
    X(MfiCertLen) X(SapBodyLen) X(EncRespErr) X(Setup1Seen) X(Setup2Seen) X(RecordSeen) X(CommandSeen) X(FeedbackSeen)
#define POSTM4_670_ROW1(X) \
    X(TeardownSeen) X(OtherRtspSeen) X(EvAccepted) X(EvRxBytes) X(NtpRx) X(NtpTx) X(ScrAccepted) X(ScrRxBytes)
#define POSTM4_670_ENUM(k) P670_##k,
enum {
    POSTM4_670_ROW0(POSTM4_670_ENUM)
    POSTM4_670_ROW1(POSTM4_670_ENUM)
    POSTM4_670_COUNT
};
#undef POSTM4_670_ENUM
#endif
