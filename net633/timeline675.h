/* 6.75 Unified boot-relative timeline & independent USB-IN passive observer.
 * Strict O(1) fixed-size state, zero malloc, zero payload/ID/credential storage.
 * Never alters protocol behavior, USB scheduling, stats633(92), or scr674 errors.
 */
#ifndef CEPROBE_TIMELINE675_H
#define CEPROBE_TIMELINE675_H

#include "timeline675_fields.h"
#include "screen674.h"
#include <string.h>

typedef struct {
    unsigned st[TIMELINE675_COUNT];
    unsigned epochMs;
    unsigned prevRxClock;
    unsigned prevRxValid;
    unsigned partialActive;
    unsigned lastCompleteWire;
    unsigned scrFrozen;
} Timeline675State;

static void tl675_reset(Timeline675State *t, unsigned epoch_ms) {
    memset(t, 0, sizeof(*t));
    t->epochMs = epoch_ms;
}

static unsigned tl675_rel(const Timeline675State *t, unsigned now_ms) {
    return (unsigned)(now_ms - t->epochMs);
}

static unsigned tl675_map_op(unsigned op) {
    if (op == 0u) return TL675_POP_VIDEO;
    if (op == 1u) return TL675_POP_CONFIG;
    if (op == 2u) return TL675_POP_KEEPALIVE;
    return TL675_POP_OTHER;
}

/* stage: 0 = SETUP1, 1 = RECORD, 2 = SETUP2 (with streams). */
static void tl675_on_ctrl_stage(Timeline675State *t, unsigned stage, unsigned now_ms) {
    unsigned rel = tl675_rel(t, now_ms);
    if (stage == 0u && !(t->st[T675_Flags] & T675_F_SETUP1)) {
        t->st[T675_Setup1Ms] = rel;
        t->st[T675_Flags] |= T675_F_SETUP1;
    } else if (stage == 1u && !(t->st[T675_Flags] & T675_F_RECORD)) {
        t->st[T675_RecordMs] = rel;
        t->st[T675_Flags] |= T675_F_RECORD;
    } else if (stage == 2u && !(t->st[T675_Flags] & T675_F_SETUP2)) {
        t->st[T675_Setup2Ms] = rel;
        t->st[T675_Flags] |= T675_F_SETUP2;
    }
}

/* Control channel close / RST / error. Never increments screen error counters. */
static void tl675_on_ctrl_end(Timeline675State *t, unsigned kind, unsigned now_ms) {
    if (kind == TL675_CTRL_END_NONE) return;
    if (!(t->st[T675_Flags] & T675_F_CTRL_END)) {
        t->st[T675_CtrlEndKind] = kind;
        t->st[T675_CtrlEndMs] = tl675_rel(t, now_ms);
        t->st[T675_Flags] |= T675_F_CTRL_END;
    }
}

static void tl675_clear_partial(Timeline675State *t) {
    t->partialActive = 0u;
    t->st[T675_Flags] &= ~T675_F_PARTIAL_START;
    t->st[T675_PartialOp] = TL675_POP_NONE;
    t->st[T675_PartialStartMs] = 0u;
    t->st[T675_PartialExpected] = 0u;
    t->st[T675_PartialReceived] = 0u;
}

static void tl675_on_scr_accept(Timeline675State *t, const Screen674State *scr, unsigned now_ms) {
    if (!(t->st[T675_Flags] & T675_F_SCR_ACC)) {
        t->st[T675_ScrAcceptMs] = tl675_rel(t, now_ms);
        t->st[T675_Flags] |= T675_F_SCR_ACC;
    }
    if (scr->st[S674_Reconnects] > 0u || scr->st[S674_ConcurrentAccepts] > 0u) {
        t->scrFrozen = 0u;
    }
    t->prevRxValid = 0u;
    t->lastCompleteWire = scr->st[S674_CompleteWireBytes];
    tl675_clear_partial(t);
}

static void tl675_on_scr_segment(Timeline675State *t, const Screen674State *scr,
                                 const void *pcb, unsigned prev_vid_cands,
                                 unsigned len, unsigned now_ms) {
    if (!len) return;
    unsigned rel = tl675_rel(t, now_ms);
    if (t->st[T675_Flags] & T675_F_CTRL_END) {
        t->st[T675_Flags] |= T675_F_SCR_POST_CTRL;
        t->st[T675_ScrPostCtrlEndBytes] += len;
    }
    t->st[T675_ScrLastRxMs] = rel;
    t->st[T675_Flags] |= T675_F_SCR_LAST_RX;

    if (pcb == scr->activePcb) {
        if (t->prevRxValid) {
            unsigned gap = (unsigned)(now_ms - t->prevRxClock);
            if (gap > t->st[T675_ScrMaxRxGapMs]) t->st[T675_ScrMaxRxGapMs] = gap;
        }
        t->prevRxClock = now_ms;
        t->prevRxValid = 1u;
    }

    if (scr->st[S674_VideoCandMsgs] > prev_vid_cands) {
        if (!(t->st[T675_Flags] & T675_F_SCR_FIRST_CAND)) {
            t->st[T675_ScrFirstCandMs] = rel;
            t->st[T675_Flags] |= T675_F_SCR_FIRST_CAND;
        }
        t->st[T675_ScrLastCandMs] = rel;
        t->st[T675_Flags] |= T675_F_SCR_LAST_CAND;
    }

    if (pcb != scr->activePcb) return;

    unsigned pkind = scr->st[S674_PartialKind];
    if (pkind == 0u) {
        t->lastCompleteWire = scr->st[S674_CompleteWireBytes];
        tl675_clear_partial(t);
    } else {
        if (!t->partialActive || scr->st[S674_CompleteWireBytes] != t->lastCompleteWire) {
            t->partialActive = 1u;
            t->st[T675_PartialStartMs] = rel;
            t->st[T675_Flags] |= T675_F_PARTIAL_START;
        }
        t->lastCompleteWire = scr->st[S674_CompleteWireBytes];
        if (pkind == 1u) {
            t->st[T675_PartialOp] = (scr->hdrHave < 5u)
                ? TL675_POP_HDR_UNDER_5
                : tl675_map_op((unsigned)scr->hdr5[4]);
            t->st[T675_PartialExpected] = SCR674_HDR_LEN;
            t->st[T675_PartialReceived] = scr->hdrHave;
        } else {
            t->st[T675_PartialOp] = tl675_map_op(scr->bodyOp);
            t->st[T675_PartialExpected] = scr->bodyExpected;
            t->st[T675_PartialReceived] = scr->bodyHave;
        }
    }
}

static void tl675_on_scr_close(Timeline675State *t, const Screen674State *scr,
                               const void *pcb, int was_active, unsigned now_ms) {
    (void)pcb;
    if (!was_active) return;
    t->prevRxValid = 0u;
    if (scr->st[S674_Reconnects] == 0u && scr->st[S674_ConcurrentAccepts] == 0u) {
        if (!t->scrFrozen) {
            t->scrFrozen = 1u;
            t->st[T675_ScrStopMs] = tl675_rel(t, now_ms);
            t->st[T675_Flags] |= T675_F_SCR_STOP;
        }
    }
}

/* Latch live inPending673 on the very first stop request BEFORE abort/release.
 * Never overwritten by repeated stop pumps or subsequent stop633(). */
static void tl675_on_usb_stop_request(Timeline675State *t, unsigned usb_in_pending) {
    if (!(t->st[T675_Flags] & T675_F_USB_STOP_LATCHED)) {
        t->st[T675_UsbInPending673] = usb_in_pending ? 1u : 0u;
        t->st[T675_Flags] |= T675_F_USB_STOP_LATCHED;
    }
}

static void tl675_on_stop(Timeline675State *t, const Screen674State *scr,
                          int was_active, unsigned usb_in_pending, unsigned now_ms) {
    if (!(t->st[T675_Flags] & T675_F_USB_STOP_LATCHED)) {
        t->st[T675_UsbInPending673] = usb_in_pending ? 1u : 0u;
        t->st[T675_Flags] |= (T675_F_USB_STOP_LATCHED | T675_F_USB_STOP_DIRECT);
    }
    if (scr->st[S674_Accepts] == 0u) return;
    if (was_active || scr->st[S674_Reconnects] > 0u || scr->st[S674_ConcurrentAccepts] > 0u) {
        if (!t->scrFrozen) {
            t->scrFrozen = 1u;
            t->st[T675_ScrStopMs] = tl675_rel(t, now_ms);
            t->st[T675_Flags] |= T675_F_SCR_STOP;
        }
    }
}

/* Count only hardware-completed IN transfers (done!=0); stop-cancelled transfers
 * (!done) are never passed here. has_data requires valid && count > 0.
 * If a transfer already completed right when stop was requested (on_stop!=0),
 * record it and mark T675_F_USB_DONE_ON_STOP so the boundary is explicit. */
static void tl675_on_usb_in_done(Timeline675State *t, int has_data, int on_stop, unsigned now_ms) {
    unsigned rel = tl675_rel(t, now_ms);
    t->st[T675_UsbInDoneCount]++;
    t->st[T675_UsbLastInDoneMs] = rel;
    t->st[T675_Flags] |= T675_F_USB_IN_DONE;
    if (has_data) {
        t->st[T675_UsbInDataCount]++;
        t->st[T675_UsbLastInDataMs] = rel;
        t->st[T675_Flags] |= T675_F_USB_IN_DATA;
    }
    if (on_stop) {
        t->st[T675_Flags] |= T675_F_USB_DONE_ON_STOP;
    }
}

#endif
