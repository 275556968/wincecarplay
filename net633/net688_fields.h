#ifndef NET688_FIELDS_H
#define NET688_FIELDS_H

#include "net687_fields.h"

#define NET688_BASE (NET687_BASE + NET687_COUNT)

/* 6.88 aggregate telemetry (10 uint32 scalar counters, zero keys/strings/payloads). */
#define NET688_ROW0(X) \
    X(InfoAudioProfile, 0) \
    X(Setup1Flags,      1) \
    X(KaRx,             2) \
    X(FocusTx,          3) \
    X(NtpSyncOk,        4) \
    X(DirectCfg6,       5) \
    X(UsbDetachNotify,  6) \
    X(BpDrips,          7) \
    X(AudSetup100Rate,  8) \
    X(AudSetup101Rate,  9)

#define FIELD688(X) NET688_ROW0(X)

enum {
    N688_InfoAudioProfile = 0,
    N688_Setup1Flags      = 1,
    N688_KaRx             = 2,
    N688_FocusTx          = 3,
    N688_NtpSyncOk        = 4,
    N688_DirectCfg6       = 5,
    N688_UsbDetachNotify  = 6,
    N688_BpDrips          = 7,
    N688_AudSetup100Rate  = 8,
    N688_AudSetup101Rate  = 9,
    N688_COUNT            = 10,
    NET688_COUNT          = N688_COUNT,

    /* N688_Setup1Flags bits (presence of keys in iPhone SETUP #1 bplist) */
    N688_S1_TIMING_PORT   = 1u << 0,
    N688_S1_KEEPALIVE     = 1u << 1,
    N688_S1_MAC           = 1u << 2,
    N688_S1_OSINFO        = 1u << 3,
    N688_S1_FEATURES      = 1u << 4,
    N688_S1_EIV_EKEY      = 1u << 5,
    N688_S1_SESSION_UUID  = 1u << 6
};

#endif
