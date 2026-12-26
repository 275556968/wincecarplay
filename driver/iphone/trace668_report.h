#pragma once
#include "trace668.h"
/* Called after report666 by the SD helper's static UTF-16 report builder. */
static void report668(const Trace668 *d) {
    field(L"trace668Starts=",d->count); field(L" trace668Lost=",d->lost);
    field(L" trace668LastCtrlAt=",d->lastCtrlAt);
    field(L" trace668Nd=",d->ndCount); field(L" trace668NdLost=",d->ndLost); add(L"\r\n");
    for(U i=0;i<d->count && i<SNAP668;i++) {
        add(L"A68 at="); field(L"",d->at[i]);
        add(L" reason="); field(L"",d->reason[i]);
        add(L" rc="); field(L"",d->rc[i]);
        add(L" ready="); field(L"",d->ready[i]);
        add(L" netState="); field(L"",d->netState[i]);
        add(L" ndState="); field(L"",d->ndState[i]);
        add(L" ndSeen="); field(L"",d->ndSeen[i]);
        add(L" ndQueued="); field(L"",d->ndQueued[i]);
        add(L" phone="); field(L"",d->phone[i]);
        add(L" rxBlocks="); field(L"",d->rxBlocks[i]);
        add(L" frIPv6="); field(L"",d->frIPv6[i]);
        add(L" frTCP="); field(L"",d->frTCP[i]);
        add(L" syn="); field(L"",d->syn[i]);
        add(L" accepted="); field(L"",d->accepted[i]);
        add(L" bytes="); field(L"",d->bytes[i]);
        add(L" queued="); field(L"",d->queued[i]);
        add(L" submitted="); field(L"",d->submitted[i]);
        add(L" full="); field(L"",d->full[i]);
        add(L" nsFull="); field(L"",d->nsFull[i]);
        add(L" naFull="); field(L"",d->naFull[i]);
        add(L" failures="); field(L"",d->failures[i]);
        add(L" inPending="); field(L"",d->inPending[i]);
        add(L" pollMsg="); field(L"",d->pollMsg[i]);
        add(L" pollTimeout="); field(L"",d->pollTimeout[i]);
        add(L" pollError="); field(L"",d->pollError[i]);
        add(L" lastCtrlMs="); field(L"",d->lastCtrlMs[i]);
        add(L"\r\n");
    }
    for(U i=0;i<d->ndCount && i<ND668;i++) {
        add(L"N68 at="); field(L"",d->ndAt[i]);
        add(L" state="); field(L"",d->ndStateHist[i]);
        add(L" queued="); field(L"",d->ndQueuedHist[i]);
        add(L"\r\n");
    }
}
