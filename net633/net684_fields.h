#ifndef NET684_FIELDS_H
#define NET684_FIELDS_H

#include "net683_fields.h"

#define NET684_BASE (NET683_BASE + NET683_COUNT)

/* 6.84 aggregate telemetry (9 uint32 scalar counters, zero keys/strings/payloads). */
#define NET684_ROW0(X) \
    X(GopDrops,      0) \
    X(ForceKfTx,     1) \
    X(ChangeModesTx, 2) \
    X(AudBufSz,      3) \
    X(AudOwnerPhone, 4) \
    X(PairFastTry,   5) \
    X(PairFastOk,    6) \
    X(PairFallback,  7) \
    X(Flags,         8)

#define FIELD684(X) NET684_ROW0(X)

enum {
    N684_GopDrops      = 0,
    N684_ForceKfTx     = 1,
    N684_ChangeModesTx = 2,
    N684_AudBufSz      = 3,
    N684_AudOwnerPhone = 4,
    N684_PairFastTry   = 5,
    N684_PairFastOk    = 6,
    N684_PairFallback  = 7,
    N684_Flags         = 8,
    N684_COUNT         = 9,
    NET684_COUNT       = N684_COUNT,

    /* N684_Flags bits */
    N684_F_GOP_BROKEN     = 1u << 0,
    N684_F_INFO_AUDIO_RES = 1u << 1,
    N684_F_AUD_BUF_SENT   = 1u << 2,
    N684_F_PAIR_OUT_SET   = 1u << 3
};

#endif
