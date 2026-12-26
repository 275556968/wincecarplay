#ifndef NET680_FIELDS_H
#define NET680_FIELDS_H

#include "cmd678_fields.h"

#define NET680_BASE (CMD678_BASE + CMD678_COUNT)

/* 6.80 streaming NCM reassembly, per-boot SRP seed, pre-SETUP1 control recovery,
   active NTP timing requests, and event-channel reply / forceKeyFrame telemetry.
   Strictly aggregate integers; zero payload, zero keys, zero device IDs. */
#define FIELD680(X) \
    X(Flags,          0) \
    X(ReasmBlocks,    1) \
    X(SplitWaits,     2) \
    X(Resyncs,        3) \
    X(NdpEarly,       4) \
    X(CtrlResets,     5) \
    X(RecoverStarts,  6) \
    X(PeerTimingPort, 7) \
    X(NtpReqTx,       8) \
    X(EvRxReply,      9)

enum {
    N680_Flags          = 0,
    N680_ReasmBlocks    = 1,
    N680_SplitWaits     = 2,
    N680_Resyncs        = 3,
    N680_NdpEarly       = 4,
    N680_CtrlResets     = 5,
    N680_RecoverStarts  = 6,
    N680_PeerTimingPort = 7,
    N680_NtpReqTx       = 8,
    N680_EvRxReply      = 9,
    N680_COUNT          = 10,
    NET680_COUNT        = N680_COUNT,

    N680_F_REASM_ACTIVE = 1u << 0,
    N680_F_SEED_MIXED   = 1u << 1,
    N680_F_PEER_TIMING  = 1u << 2,
    N680_F_EV_RKEY_OK   = 1u << 3,
    N680_F_FKF_SENT     = 1u << 4,
    N680_F_RECOVERED    = 1u << 5
};

#endif
