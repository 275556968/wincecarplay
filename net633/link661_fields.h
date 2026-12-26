/* 6.61 per-NS attribution and post-accept visibility boundary.
 * Compact scalar timestamps, bitmaps and counts only. No addresses or packets. */
#ifndef CEPROBE_LINK661_FIELDS_H
#define CEPROBE_LINK661_FIELDS_H
#define LINK661_BASE 354u
#define LINK661_ROW0(X) \
    X(Ns0Ms) X(Ns0F) X(Ns0Opt) X(Ns0NaMs) X(Ns1Ms) X(Ns1F) X(Ns1Opt) X(Ns1NaMs) X(NsMore)
#define LINK661_ROW1(X) \
    X(PreV6Ms) X(PreN6Ms) X(PostV6Ms) X(PostN6Ms) X(PostN6LMs) X(PostNcmErr) X(PostInDrop) X(PostV6In) X(PostTcpRx) X(PostAppRx) X(PostF)
#define LINK661_ENUM(k) L661_##k,
enum {
    LINK661_ROW0(LINK661_ENUM)
    LINK661_ROW1(LINK661_ENUM)
    LINK661_COUNT
};
#undef LINK661_ENUM
#endif
