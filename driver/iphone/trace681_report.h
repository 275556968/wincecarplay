#pragma once
/* Overflow fallback ONLY for the post-stop text formatter. No changes to the
   trace collectors, their loss counters, or the ordinary report format.
   Each uint32 uses six fixed base-64 digits (MSD first), never raw bytes.
   P and S stay in callback order, including equal timestamps. */
static U useCompact681;
static void digits681(U value,U shift) {
    static const C alphabet[]=L"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/";
    for(;;) {
        put(alphabet[(value>>shift)&63u]);
        if(!shift)return;
        shift-=6;
    }
}
static void compact666_681(const Trace666 *d) {
    U np=d->polls,ns=d->sends,si=0;
    field(L"trace666Polls=",np);field(L" trace666Sends=",ns);
    field(L" trace666Lost=",d->lost);add(L"\r\nT681=");
    if(np<=POLLS666 && ns<=SENDS666) {
        for(U pi=0;pi<=np;pi++) {
            while(si<ns && (U)(d->sendMeta[si]>>8)==pi) {
                put('S');
                digits681(d->sendAt[si],30);
                digits681(d->sendMeta[si]&255u,6);
                si++;
            }
            if(pi<np) {
                put('P');
                digits681(d->pollAt[pi],30);
                digits681(d->pollMeta[pi],30);
            }
        }
    }
    add(L"\r\n");
}
static void compact668_681(const Trace668 *d) {
    field(L"trace668Starts=",d->count);field(L" trace668Lost=",d->lost);
    field(L" trace668LastCtrlAt=",d->lastCtrlAt);
    field(L" trace668Nd=",d->ndCount);field(L" trace668NdLost=",d->ndLost);add(L"\r\n");
    for(U i=0;i<d->count && i<SNAP668;i++) {
        add(L"A681=");
        digits681(d->at[i],30);
        digits681(d->reason[i],30);
        digits681(d->rc[i],30);
        digits681(d->ready[i],30);
        digits681(d->netState[i],30);
        digits681(d->ndState[i],30);
        digits681(d->ndSeen[i],30);
        digits681(d->ndQueued[i],30);
        digits681(d->phone[i],30);
        digits681(d->rxBlocks[i],30);
        digits681(d->frIPv6[i],30);
        digits681(d->frTCP[i],30);
        digits681(d->syn[i],30);
        digits681(d->accepted[i],30);
        digits681(d->bytes[i],30);
        digits681(d->queued[i],30);
        digits681(d->submitted[i],30);
        digits681(d->full[i],30);
        digits681(d->nsFull[i],30);
        digits681(d->naFull[i],30);
        digits681(d->failures[i],30);
        digits681(d->inPending[i],30);
        digits681(d->pollMsg[i],30);
        digits681(d->pollTimeout[i],30);
        digits681(d->pollError[i],30);
        digits681(d->lastCtrlMs[i],30);
        add(L"\r\n");
    }
    for(U i=0;i<d->ndCount && i<ND668;i++) {
        add(L"N681=");
        digits681(d->ndAt[i],30);
        digits681(d->ndStateHist[i],30);
        digits681(d->ndQueuedHist[i],30);
        add(L"\r\n");
    }
}
