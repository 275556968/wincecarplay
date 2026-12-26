#pragma once
/* Called by the SD helper only, never from the USB pump. Reconstruct the
   actual call order also when poll completion and resend share one tick.
   P66 = elapsed, kind (or P60 status), length; S66 = elapsed, trigger, rc. */
static void report666(const Trace666 *d) {
    U np=d->polls, ns=d->sends, si=0;
    field(L"trace666Polls=",np); field(L" trace666Sends=",ns);
    field(L" trace666Lost=",d->lost); add(L"\r\n");
    if(np>POLLS666 || ns>SENDS666) return;
    for(U pi=0;pi<=np;pi++) {
        while(si<ns && (U)(d->sendMeta[si]>>8)==pi) {
            U m=d->sendMeta[si];
            field(L"S66 ",d->sendAt[si]); field(L" ",(m>>5)&7u);
            field(L" ",m&31u); add(L"\r\n");
            si++;
        }
        if(pi<np) {
            U m=d->pollMeta[pi];
            field(L"P66 ",d->pollAt[pi]); field(L" ",m&65535u);
            field(L" ",m>>16); add(L"\r\n");
        }
    }
}
