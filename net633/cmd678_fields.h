#ifndef CMD678_FIELDS_H
#define CMD678_FIELDS_H

#include "screen676_fields.h"

#define CMD678_BASE (SCREEN676_BASE + SCREEN676_COUNT)

/* 6.78 POST /command classification + HAP-encrypted event-channel updateViewArea telemetry.
   Strictly aggregate integers; zero payload, zero keys, zero device IDs. */
#define FIELD678(X) \
    X(Flags,              0) \
    X(CmdModesChanged,    1) \
    X(CmdRequestViewArea, 2) \
    X(CmdDisableBt,       3) \
    X(CmdRequestUi,       4) \
    X(CmdOther,           5) \
    X(CmdParseErr,        6) \
    X(EvKeyReady,         7) \
    X(EvUpdateSent,       8) \
    X(EvWriteErr,         9)

enum {
    C678_COUNT = 10,
    CMD678_COUNT = C678_COUNT,
    C678_F_EV_KEY_READY    = 1u << 0,
    C678_F_EV_PCB_ACTIVE   = 1u << 1,
    C678_F_UPDATE_SENT     = 1u << 2,
    C678_F_UPDATE_PENDING  = 1u << 3,
    C678_F_EV_WRITE_ERR    = 1u << 4
};

#endif
