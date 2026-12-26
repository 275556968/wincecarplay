#pragma once
/* 6.68 host-side startup state trace. Metadata only; times are milliseconds
   from the post60() origin, matching trace666. No addresses or packet bytes. */
enum { SNAP668 = 4, ND668 = 8 };
typedef struct {
    volatile U count, lost, lastCtrlAt, ndCount, ndLost, ndLast;
    /* One snapshot per 0x4301 attempt. */
    volatile U at[SNAP668], reason[SNAP668], rc[SNAP668], ready[SNAP668];
    volatile U netState[SNAP668], ndState[SNAP668], ndSeen[SNAP668], ndQueued[SNAP668];
    volatile U phone[SNAP668], rxBlocks[SNAP668], frIPv6[SNAP668], frTCP[SNAP668];
    volatile U syn[SNAP668], accepted[SNAP668], bytes[SNAP668];
    volatile U queued[SNAP668], submitted[SNAP668], full[SNAP668];
    volatile U nsFull[SNAP668], naFull[SNAP668], failures[SNAP668], inPending[SNAP668];
    volatile U pollMsg[SNAP668], pollTimeout[SNAP668], pollError[SNAP668], lastCtrlMs[SNAP668];
    /* Observed neighbor-cache state transitions (bounded, no loss allowed). */
    volatile U ndAt[ND668], ndStateHist[ND668], ndQueuedHist[ND668];
} Trace668;
_Static_assert(sizeof(Trace668)==536,"6.68 trace layout");
