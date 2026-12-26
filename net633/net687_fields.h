#ifndef NET687_FIELDS_H
#define NET687_FIELDS_H

#include "net684_fields.h"

#define NET687_BASE (NET684_BASE + NET684_COUNT)

/* 6.87 aggregate telemetry (10 uint32 scalar counters, zero keys/strings/payloads). */
#define NET687_ROW0(X) \
    X(InfoResMode,     0) \
    X(BpPauses,        1) \
    X(BpMaxHoldMs,     2) \
    X(BpTimeouts,      3) \
    X(SetupStreamMask, 4) \
    X(AudSetupSeen,    5) \
    X(AudSetupRejMask, 6) \
    X(AudFmtSeen,      7) \
    X(ModesAudEnt,     8) \
    X(UsbAcceptFlags,  9)

#define FIELD687(X) NET687_ROW0(X)

enum {
    N687_InfoResMode     = 0,
    N687_BpPauses        = 1,
    N687_BpMaxHoldMs     = 2,
    N687_BpTimeouts      = 3,
    N687_SetupStreamMask = 4,
    N687_AudSetupSeen    = 5,
    N687_AudSetupRejMask = 6,
    N687_AudFmtSeen      = 7,
    N687_ModesAudEnt     = 8,
    N687_UsbAcceptFlags  = 9,
    N687_COUNT           = 10,
    NET687_COUNT         = N687_COUNT,

    /* N687_SetupStreamMask bits */
    N687_SS_110   = 1u << 0,
    N687_SS_100   = 1u << 1,
    N687_SS_101   = 1u << 2,
    N687_SS_102   = 1u << 3,
    N687_SS_103   = 1u << 4,
    N687_SS_OTHER = 1u << 5,

    /* N687_AudSetupRejMask bits */
    N687_AR_DISABLED    = 1u << 0,
    N687_AR_NO_KEY      = 1u << 1,
    N687_AR_NO_CID      = 1u << 2,
    N687_AR_NO_FMT      = 1u << 3,
    N687_AR_BAD_LPCM    = 1u << 4,
    N687_AR_SETUP_FAIL  = 1u << 5,
    N687_AR_UNSUP_102_3 = 1u << 6,

    /* N687_UsbAcceptFlags bits */
    N687_UA_FIRST_NOTIFY = 1u << 0,
    N687_UA_FIRST_ACCEPT = 1u << 1,
    N687_UA_AFTER_NOTIFY = 1u << 2,
    N687_UA_AFTER_ACCEPT = 1u << 3
};

#endif
