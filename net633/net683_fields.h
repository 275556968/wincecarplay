#ifndef NET683_FIELDS_H
#define NET683_FIELDS_H

#include "net682_fields.h"

#define NET683_BASE (NET682_BASE + NET682_COUNT)

/* 6.83 full-CarPlay aggregate telemetry (18 uint32 counters in 2 rows of 9).
   Strictly scalar counts, enums, and bitmasks; zero raw payload, zero keys. */
#define NET683_ROW0(X) \
    X(UsbReadSz,     0) \
    X(TailRawNcmh,   1) \
    X(TailRawNdp,    2) \
    X(TailRawV6Eth,  3) \
    X(TailFirstOff,  4) \
    X(TailZeroBytes, 5) \
    X(AudSetup100,   6) \
    X(AudSetup101,   7) \
    X(AudTeardown,   8)

#define NET683_ROW1(X) \
    X(AudRxPkts,     9) \
    X(AudDecOk,     10) \
    X(AudDecFail,   11) \
    X(AudDropFull,  12) \
    X(AudCtrlPkts,  13) \
    X(AudLastRate,  14) \
    X(AudLastCh,    15) \
    X(NightModeTx,  16) \
    X(ModeFlags,    17)

#define FIELD683(X) NET683_ROW0(X) NET683_ROW1(X)

enum {
    N683_UsbReadSz     = 0,
    N683_TailRawNcmh   = 1,
    N683_TailRawNdp    = 2,
    N683_TailRawV6Eth  = 3,
    N683_TailFirstOff  = 4,
    N683_TailZeroBytes = 5,
    N683_AudSetup100   = 6,
    N683_AudSetup101   = 7,
    N683_AudTeardown   = 8,
    N683_AudRxPkts     = 9,
    N683_AudDecOk      = 10,
    N683_AudDecFail    = 11,
    N683_AudDropFull   = 12,
    N683_AudCtrlPkts   = 13,
    N683_AudLastRate   = 14,
    N683_AudLastCh     = 15,
    N683_NightModeTx   = 16,
    N683_ModeFlags     = 17,
    N683_COUNT         = 18,
    NET683_COUNT       = N683_COUNT,

    /* N683_ModeFlags bits */
    N683_MF_PERMANENT  = 1u << 0,
    N683_MF_AUDIO_EN   = 1u << 1,
    N683_MF_NIGHT_MODE = 1u << 2,
    N683_MF_ASYNC_DEC  = 1u << 3
};

#endif
