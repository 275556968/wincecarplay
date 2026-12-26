#ifndef NET682_FIELDS_H
#define NET682_FIELDS_H

#include "net680_fields.h"

#define NET682_BASE (NET680_BASE + NET680_COUNT)

/* 6.82 port-7003 TCP stall & feed680 NCM tail source/structure telemetry.
   Strictly aggregate integers and structural enums; zero raw payload, zero keys. */
#define NET682_ROW0(X) \
    X(ScrSegTotal,     0) \
    X(ScrSegInOrder,   1) \
    X(ScrSegBehind,    2) \
    X(ScrSegAhead,     3) \
    X(ScrSegNoPcb,     4) \
    X(ScrInOrderDrop,  5) \
    X(ScrInputErr,     6) \
    X(ScrOoseqHit,     7) \
    X(ScrFirstStallMs, 8) \
    X(ScrLastStallMs,  9) \
    X(ScrLastDelta,   10) \
    X(ScrLastInfo,    11)

#define NET682_ROW1(X) \
    X(NcmDropNoNcmh,   12) \
    X(NcmDropFound,    13) \
    X(NcmDropBadNtb,   14) \
    X(NcmDropOverflow, 15) \
    X(NcmDropBadHdr,   16) \
    X(NcmBadMask,      17) \
    X(NcmMaxUsbBytes,  18) \
    X(NcmMaxTailUsb,   19) \
    X(NcmMaxTailPrev,  20) \
    X(NcmMaxTailKind,  21)

#define FIELD682(X) NET682_ROW0(X) NET682_ROW1(X)

enum {
    N682_ScrSegTotal     = 0,
    N682_ScrSegInOrder   = 1,
    N682_ScrSegBehind    = 2,
    N682_ScrSegAhead     = 3,
    N682_ScrSegNoPcb     = 4,
    N682_ScrInOrderDrop  = 5,
    N682_ScrInputErr     = 6,
    N682_ScrOoseqHit     = 7,
    N682_ScrFirstStallMs = 8,
    N682_ScrLastStallMs  = 9,
    N682_ScrLastDelta    = 10,
    N682_ScrLastInfo     = 11,
    N682_NcmDropNoNcmh   = 12,
    N682_NcmDropFound    = 13,
    N682_NcmDropBadNtb   = 14,
    N682_NcmDropOverflow = 15,
    N682_NcmDropBadHdr   = 16,
    N682_NcmBadMask      = 17,
    N682_NcmMaxUsbBytes  = 18,
    N682_NcmMaxTailUsb   = 19,
    N682_NcmMaxTailPrev  = 20,
    N682_NcmMaxTailKind  = 21,
    N682_COUNT           = 22,
    NET682_COUNT         = N682_COUNT,

    /* N682_ScrLastInfo dir field (bits 24..31) */
    N682_DIR_NONE        = 0u,
    N682_DIR_INORDER_DRP = 1u,
    N682_DIR_BEHIND      = 2u,
    N682_DIR_AHEAD       = 3u,
    N682_DIR_NOPCB       = 4u,

    /* N682_NcmBadMask bits */
    N682_BAD_HOPS_ND     = 1u << 0,
    N682_BAD_NDP_SIG     = 1u << 1,
    N682_BAD_NDP_LEN     = 1u << 2,
    N682_BAD_NDP_OVLP    = 1u << 3,
    N682_BAD_DG_RANGE    = 1u << 4,
    N682_BAD_DG_COUNT    = 1u << 5,
    N682_BAD_NEXT_PTR    = 1u << 6,
    N682_BAD_DG_OVLP     = 1u << 7,

    /* N682_NcmMaxTailKind structural enum (zero raw bytes) */
    N682_TAIL_NONE       = 0u,
    N682_TAIL_ALL_ZERO   = 1u,
    N682_TAIL_NZ_OTHER   = 2u,
    N682_TAIL_NCMH_BAD   = 3u,
    N682_TAIL_NDP_SIG    = 4u,
    N682_TAIL_ZERO_LEAD  = 5u,
    N682_TAIL_IPV6_ETH   = 6u
};

#endif
