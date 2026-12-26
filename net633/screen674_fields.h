/* 6.74 Passive screen-channel outer-header metadata counters.
 * Numeric counts, byte totals, and monotonic relative timestamps only.
 * Zero payloads, credentials, keys, addresses, or content fingerprints. */
#ifndef CEPROBE_SCREEN674_FIELDS_H
#define CEPROBE_SCREEN674_FIELDS_H
#define SCREEN674_BASE 459u
#define SCREEN674_ROW0(X) \
    X(Accepts) X(Reconnects) X(ConcurrentAccepts) X(PeerEofCount) X(ErrCount) X(OversizeCount) X(StopReason) X(StateAt10s)
#define SCREEN674_ROW1(X) \
    X(RxBytes) X(CompleteWireBytes) X(PartialBytes) X(UnclassifiedBytes) X(PartialKind) X(PartialExpected) X(PartialHdrBytes) X(PartialBodyBytes)
#define SCREEN674_ROW2(X) \
    X(KeepaliveMsgs) X(ConfigMsgs) X(VideoCandMsgs) X(EmptyVideoMsgs) X(NonEmptyKeepaliveMsgs) X(UnknownOpMsgs)
#define SCREEN674_ROW3(X) \
    X(TimeFlags) X(AcceptMs) X(FirstRxRelMs) X(LastRxRelMs) X(FirstCfgRelMs) X(FirstCandRelMs) X(StopRelMs)
#define SCREEN674_ENUM(k) S674_##k,
enum {
    SCREEN674_ROW0(SCREEN674_ENUM)
    SCREEN674_ROW1(SCREEN674_ENUM)
    SCREEN674_ROW2(SCREEN674_ENUM)
    SCREEN674_ROW3(SCREEN674_ENUM)
    SCREEN674_COUNT
};
#undef SCREEN674_ENUM

enum {
    SCR674_STOP_NONE = 0,
    SCR674_STOP_WINDOW_CLEAN = 1,
    SCR674_STOP_WINDOW_PARTIAL_HDR = 2,
    SCR674_STOP_WINDOW_PARTIAL_BODY = 3,
    SCR674_STOP_PEER_EOF_CLEAN = 4,
    SCR674_STOP_PEER_EOF_PARTIAL_HDR = 5,
    SCR674_STOP_PEER_EOF_PARTIAL_BODY = 6,
    SCR674_STOP_OVERSIZE = 7,
    SCR674_STOP_TCP_ERR = 8,
    SCR674_STOP_CONCURRENT = 9
};

enum {
    SCR674_ST10_NOT_REACHED = 0,
    SCR674_ST10_NO_BYTES = 1,
    SCR674_ST10_KEEPALIVE_ONLY = 2,
    SCR674_ST10_CONFIG_NO_VIDEO = 3,
    SCR674_ST10_VIDEO_CAND = 4,
    SCR674_ST10_INCOMPLETE_OR_OTHER = 5
};

enum {
    SCR674_TF_ACCEPT = 1u << 0,
    SCR674_TF_FIRST_RX = 1u << 1,
    SCR674_TF_LAST_RX = 1u << 2,
    SCR674_TF_FIRST_CFG = 1u << 3,
    SCR674_TF_FIRST_CAND = 1u << 4,
    SCR674_TF_STOP = 1u << 5,
    SCR674_TF_TEN_SEC = 1u << 6
};
#endif
