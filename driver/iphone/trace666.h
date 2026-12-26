#pragma once
/* SD 6.66: metadata only. No packet data, pointers, I/O, allocation or clock
   calls in the live trace. All ticks are unsigned ms from post60's origin.
   The loop starts lastPoll=begin, checks elapsed<60000 and polls at most
   once per 250 ms. A poll can cause one availability retry, even on failure;
   initial start and each of the two timers are separately bounded. */
enum {
    POLLS666 = 240, SENDS666 = POLLS666 + 3,
    START666_ARMED = 1, START666_6S = 2, START666_15S = 3,
    START666_AVAIL = 4, START666_FALLBACK = 5
};
typedef struct {
    volatile U polls, sends, lost;
    volatile U pollAt[POLLS666], pollMeta[POLLS666];
    volatile U sendAt[SENDS666];
    /* prior poll count : 8, trigger : 3, result : 5 (31 = other error). */
    volatile unsigned short sendMeta[SENDS666];
} Trace666;
_Static_assert(sizeof(Trace666)==3392 && POLLS666<256,"6.66 trace layout");

static inline void poll666(Trace666 *d,U at,U status,U kind,U len) {
    U i=d->polls;
    if(i>=POLLS666) { d->lost++; return; }
    /* P60_MSG=1 carries a complete message with 16-bit kind/length.
       Zero length unambiguously identifies a timeout, error or stop. */
    d->pollAt[i]=at;
    d->pollMeta[i]=status==1 ? ((len<<16)|(kind&65535u)) : status;
    d->polls=i+1;
}
static inline void send666(Trace666 *d,U at,U reason,U rc) {
    U i=d->sends;
    if(i>=SENDS666) { d->lost++; return; }
    d->sendAt[i]=at;
    d->sendMeta[i]=(unsigned short)((d->polls<<8)|(reason<<5)|(rc<31u ? rc : 31u));
    d->sends=i+1;
}
