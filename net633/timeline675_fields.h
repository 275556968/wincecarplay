/* 6.75 Unified control/screen/USB-IN passive timeline metadata fields.
 * Strictly fixed-size aggregate counters; zero payloads, IDs, or credentials.
 */
#ifndef CEPROBE_TIMELINE675_FIELDS_H
#define CEPROBE_TIMELINE675_FIELDS_H

#include "screen674_fields.h"

#define TIMELINE675_BASE (SCREEN674_BASE + SCREEN674_COUNT)

enum {
    T675_Flags = 0,
    T675_Setup1Ms,
    T675_RecordMs,
    T675_Setup2Ms,
    T675_CtrlEndKind,
    T675_CtrlEndMs,
    T675_ScrPostCtrlEndBytes,
    T675_ScrMaxRxGapMs,

    T675_ScrAcceptMs,
    T675_ScrFirstCandMs,
    T675_ScrLastCandMs,
    T675_ScrLastRxMs,
    T675_ScrStopMs,
    T675_PartialOp,
    T675_PartialStartMs,
    T675_PartialExpected,

    T675_PartialReceived,
    T675_UsbInPending673,
    T675_UsbInDoneCount,
    T675_UsbInDataCount,
    T675_UsbLastInDoneMs,
    T675_UsbLastInDataMs,
    TIMELINE675_COUNT
};

/* Presence / event bitmask in T675_Flags (distinguishes missing vs 0 ms). */
enum {
    T675_F_SETUP1        = 1u << 0,
    T675_F_RECORD        = 1u << 1,
    T675_F_SETUP2        = 1u << 2,
    T675_F_CTRL_END      = 1u << 3,
    T675_F_SCR_ACC       = 1u << 4,
    T675_F_SCR_FIRST_CAND = 1u << 5,
    T675_F_SCR_LAST_CAND  = 1u << 6,
    T675_F_SCR_LAST_RX   = 1u << 7,
    T675_F_SCR_STOP      = 1u << 8,
    T675_F_PARTIAL_START = 1u << 9,
    T675_F_USB_IN_DONE   = 1u << 10,
    T675_F_USB_IN_DATA      = 1u << 11,
    T675_F_SCR_POST_CTRL    = 1u << 12,
    T675_F_USB_STOP_LATCHED = 1u << 13,
    T675_F_USB_STOP_DIRECT  = 1u << 14,
    T675_F_USB_DONE_ON_STOP = 1u << 15
};

/* Control channel end kind in T675_CtrlEndKind. */
enum {
    TL675_CTRL_END_NONE = 0u,
    TL675_CTRL_END_EOF  = 1u,
    TL675_CTRL_END_RST  = 2u,
    TL675_CTRL_END_ERR  = 3u
};

/* Current incomplete screen message outer-header class in T675_PartialOp. */
enum {
    TL675_POP_NONE        = 0u,
    TL675_POP_HDR_UNDER_5 = 1u,
    TL675_POP_VIDEO       = 2u,
    TL675_POP_CONFIG      = 3u,
    TL675_POP_KEEPALIVE   = 4u,
    TL675_POP_OTHER       = 5u
};

#define TIMELINE675_ROW0(F) \
    F(Flags) F(Setup1Ms) F(RecordMs) F(Setup2Ms) \
    F(CtrlEndKind) F(CtrlEndMs) F(ScrPostCtrlEndBytes) F(ScrMaxRxGapMs)

#define TIMELINE675_ROW1(F) \
    F(ScrAcceptMs) F(ScrFirstCandMs) F(ScrLastCandMs) F(ScrLastRxMs) \
    F(ScrStopMs) F(PartialOp) F(PartialStartMs) F(PartialExpected)

#define TIMELINE675_ROW2(F) \
    F(PartialReceived) F(UsbInPending673) F(UsbInDoneCount) F(UsbInDataCount) \
    F(UsbLastInDoneMs) F(UsbLastInDataMs)

#endif
