/* 6.40: RAM-only diagnostics. Times are relative to the listener, not wall time.
 * The "start" is a comparison marker only. No session commands or I/O here. */
#pragma once

enum { READY_ADDR=1, READY_PORT=2, READY_IF=4, READY_LISTEN=8, READY_ALL=15 };
enum {
    T_LISTEN, T_PUMP, T_IN_ARMED, T_IPV6, T_OUT_FULL, T_NS_FULL, T_NA_TARGET,
    T_PEER_CONFIRMED, T_START, T_DEADLINE, T_SYN, T_SYNACK, T_ACCEPT, T_DATA,
    T_FIN, T_ERROR, T_STOP, T_COUNT
};
enum { OBS_MESSAGE=1, OBS_TIMEOUT=2, OBS_READ_ERROR=3, OBS_SLOTS=8 };
typedef struct {
    unsigned ms, status, kind, length;
} Observation640;
typedef struct {
    unsigned messages, timeouts, errors, used, omitted;
    Observation640 log[OBS_SLOTS];
} Phase640;
typedef struct {
    unsigned origin, budget, checks;
    unsigned first[T_COUNT];
    Phase640 phase[2];
    unsigned pumpCalls, lastPumpMs, maxPumpGapMs, idleRotations;
} Timing640;

#define NOT_SEEN640 (~0u)
static void mark640(Timing640 *t, unsigned event, unsigned now) {
    if (t->first[event] == NOT_SEEN640) t->first[event] = now - t->origin;
}

static void reset640(Timing640 *t, unsigned now, unsigned budget, unsigned checks) {
    memset(t, 0, sizeof(*t));
    for (unsigned i=0; i<T_COUNT; ++i) t->first[i] = NOT_SEEN640;
    t->origin = now;
    t->budget = budget;
    t->checks = checks;
    if (checks & READY_LISTEN) mark640(t, T_LISTEN, now);
    if (checks != READY_ALL) mark640(t, T_ERROR, now);
    else if (!budget) mark640(t, T_START, now); /* 6.39 ordering */
}

static void sample_pump640(Timing640 *t, unsigned now, int result) {
    unsigned elapsed=now-t->origin;
    unsigned gap=elapsed-t->lastPumpMs;
    if (t->pumpCalls && gap > t->maxPumpGapMs) t->maxPumpGapMs=gap;
    t->lastPumpMs=elapsed;
    ++t->pumpCalls;
    if (result==1) ++t->idleRotations;
    mark640(t,T_PUMP,now);
}

/* A matching target in an NA is not unicast proof. Only the independent RAM
 * peer can confirm delivery of its own echoed token. A late proof remains
 * visible, but cannot convert a timeout into an on-time marker. */
static void gate640(Timing640 *t, unsigned now, unsigned verified) {
    if (t->first[T_STOP] != NOT_SEEN640 || t->first[T_ERROR] != NOT_SEEN640) return;
    if (verified) mark640(t, T_PEER_CONFIRMED, now);
    if (t->first[T_START] != NOT_SEEN640 || t->first[T_DEADLINE] != NOT_SEEN640) return;
    if (now - t->origin >= t->budget) mark640(t, T_DEADLINE, now);
    else if (verified) mark640(t, T_START, now);
}

/* Separate budgets keep a pre-start burst from hiding all post-start events.
 * Ordinary timeouts are counted but never consume message/error slots. */
static int control640(Timing640 *t, unsigned now, unsigned status,
                      unsigned kind, unsigned length) {
    if (t->first[T_STOP] != NOT_SEEN640 || status < OBS_MESSAGE || status > OBS_READ_ERROR)
        return 0;
    if (status == OBS_MESSAGE && (kind > 65535 || length > 65535)) return 0;
    Phase640 *p=&t->phase[t->first[T_START] != NOT_SEEN640];
    if (status == OBS_TIMEOUT) { ++p->timeouts; return 1; }
    if (status == OBS_MESSAGE) ++p->messages;
    else { ++p->errors; kind=length=0; }
    if (p->used == OBS_SLOTS) { ++p->omitted; return 1; }
    Observation640 *row = &p->log[p->used++];
    row->ms=now-t->origin; row->status=status; row->kind=kind; row->length=length;
    return 1;
}
