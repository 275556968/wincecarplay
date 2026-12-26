/* CE ARM pure timing experiment. The Host633 table lives entirely in RAM.
 * No phone protocol, credentials, system USB calls or sockets are linked. */
#if !defined(OFFLINE645) || !defined(NET644)
#error RAM-only 6.44 scheduling baseline required
#endif
#ifndef FIXED645
static unsigned offlineLimit645;
#endif
#include "port645.inc"

#define NEXT627
#define NEXT642
#define NEXT644
#define NONE645 (~0u)
enum { RX645=5, TX645=6, CONTROL645=7, XFER645=77, WAIT645=78 };
enum { OK645=0, EXPIRED645=1, STOP645=2 };
enum { MAX_MOVES=384, MAX_POLLS=192 };
typedef struct {
    U gate, shortPoll, tick, retire, origin, firstWork, markerCost;
    U outAfter, inAfter, lifetime; /* relative to marker; NONE645 = silent */
    U fromEnd, outCost, warmLimit, service;
} Options;
typedef struct { U pipe, submit, ready, decision, release, reason; } Move;
typedef struct { U begin, end; } Poll;
typedef struct {
    U magic, size, error, stopAt, endAt, pumpCalls, maxGap, polls, waits;
    U starts, at[4], armedAtStart, moves, observedSyn, serviced;
    Move log[MAX_MOVES];
    Poll control[MAX_POLLS];
} Result;

typedef u8_t B;
typedef Host633 Host19;
typedef Host633 LinkHost;
typedef struct { U os,usb,count; } Rx22;
typedef struct { U stop; } Snapshot;
typedef struct { Snapshot after; U controlUSB,controlOS; } LinkState;
typedef struct { U origin,startAtMs,startDoneMs; } ClockMarks;
typedef struct {
    U lwErr,ncmLinkReadyMs,ncmFirstNsMs,ncmFirstPeerNaMs,startResult;
    U startLen,startIO,startMs,ncmFirstStartMs,ncmStartCount,lwStartRetry,ncmStartAgainMs;
} Counts;
enum { T640_START=1, T640_STARTDONE=2, P60_MSG=1, P60_TIMEOUT=2 };

static Options cfg;
static Result *result;
static U simTime, lastTick, poll627, ctrlPending, finishing, offered;
static Move *move;
static const B *offeredFrame;
static B *rxBuffer;
static U frameLen, transferLen;

static void problem(U n) { if (!result->error) result->error=n; }
static U GetTickCount(void) { return simTime; }
static U GetLastError(void) { return 0; }
static U elapsed(void) { return simTime - cfg.origin; }
static void service645(void);
static void Sleep(U n) {
    if (n!=5) problem(10);
    simTime+=cfg.tick;
    if (cfg.service && ctrlPending==1 && !result->error) service645();
}
static int stop19(const Snapshot *s) { return s->stop || result->error; }
static int stopped16(const LinkState *x) { return stop19(&x->after); }

/* The real phase-5 wait and the USB transfer error mapping, extracted verbatim. */
#include "wait645.inc"

/* Independent mock handles: a control read can be waiting while the data
 * endpoint owns a buffer. No second data request until release succeeds. */
static U submit645(U pipe,void *fn,void *arg,U flags,U n,B *buf,U zero) {
    if (fn || arg || zero || !buf || !n || finishing) {problem(11);return 0;}
    if (pipe==CONTROL645) {
        if (ctrlPending || flags!=0x380 || n!=512) {problem(12);return 0;}
        ctrlPending=1; ++result->waits; return WAIT645;
    }
    if (move || result->moves>=MAX_MOVES ||
        !((pipe==RX645 && flags==0x380 && n>=frameLen) ||
          (pipe==TX645 && flags==0x100))) {problem(13);return 0;}
    move=&result->log[result->moves++];
    move->pipe=pipe; move->submit=elapsed(); move->ready=NONE645;
    transferLen=n; rxBuffer=pipe==RX645 ? buf : 0;
    return XFER645;
}

/* A transfer can complete between two host polls. Record that time separately
 * from when the ARM consumes it. An offered frame can be retained indefinitely
 * (lifetime 0) or deliberately expire to test a missed-read boundary. */
static U completed645(U h) {
    if (h==WAIT645 && ctrlPending) return 0;
    if (h!=XFER645 || !move) {problem(14);return 0;}
    if (move->reason || move->ready!=NONE645) return 1;
    if (!result->starts) return 0;
    U isIn=move->pipe==RX645;
    U delay=isIn ? cfg.inAfter : cfg.outAfter;
    if (delay==NONE645 || (isIn && offered)) return 0;
    U at=result->at[0]+delay;
    if (isIn && cfg.lifetime && move->submit>=at+cfg.lifetime) return 0;
    if (at<move->submit) at=move->submit;
    if (!isIn) at+=cfg.outCost;
    if (elapsed()<at) return 0;
    move->ready=at;
    if (isIn) { memcpy(rxBuffer,offeredFrame,frameLen); offered=1; }
    return 1;
}
static U status645(U h,U *n,U *error) {
    if (h!=XFER645 || !move || move->ready==NONE645 || move->reason) {
        problem(15);return 0;
    }
    move->decision=elapsed();
    *n=move->pipe==RX645 ? frameLen : transferLen; *error=0;
    return 1;
}
static U abort645(U h,U flags) {
    if (flags) {problem(16);return 0;}
    if (h==WAIT645 && ctrlPending==1) ctrlPending=2;
    else if (h==XFER645 && move && move->ready==NONE645 && !move->reason) {
        move->decision=elapsed();
        move->reason=finishing ? STOP645 : EXPIRED645;
    } else {problem(17);return 0;}
    simTime+=cfg.retire;
    return 1;
}
static U release645(U h) {
    if (h==WAIT645 && ctrlPending==2) {ctrlPending=0;return 1;}
    if (h!=XFER645 || !move || (!move->reason && move->ready==NONE645)) {
        problem(18);return 0;
    }
    move->release=elapsed();
    move=0; rxBuffer=0;
    return 1;
}
static const Host633 bus={
    .bulk=submit645,.complete=completed645,.status=status645,
    .abort=abort645,.release=release645
};

/* Model only the empty control receive path. The caller checks the outer
 * deadline BEFORE transfer17 and loops on an idle timeout (return 15).
 * No data is constructed or sent on this path. */
static U idle_poll645(void *v,U start,U budget,U *kind,U *length) {
    (void)v; *kind=*length=0;
    if (result->polls>=MAX_POLLS) {problem(19);return P60_TIMEOUT;}
    Poll *sample=&result->control[result->polls++];
    sample->begin=elapsed();
    LinkState link={{0},0,0};
    U cleanup=0,count=0;
    B buf[512];
    while (GetTickCount()-start<budget) {
        U rc=transfer17(&bus,CONTROL645,buf,1,&link,&cleanup,0,&count);
        if (rc!=15 || cleanup || ctrlPending) {problem(20);break;}
    }
    sample->end=elapsed();
    return P60_TIMEOUT;
}

/* All starts are timing marks only. Simulate the cost, never issue a request. */
static U marker645(void *v,U *n) {
    (void)v; *n=0;
    if (result->starts>=4) {problem(21);return 1;}
    if (!result->starts) result->armedAtStart=move && move->pipe==RX645;
    result->at[result->starts++]=elapsed();
    simTime+=cfg.markerCost;
    return 0;
}
static void t640_mark(ClockMarks *tm,U bit,U *when,U now) {
    (void)bit; *when=now-tm->origin;
}
static void t640_sample(ClockMarks *tm,U now) {
    (void)tm;
    if (!result->pumpCalls++) simTime+=cfg.firstWork;
    else if (now-lastTick>result->maxGap) result->maxGap=now-lastTick;
    lastTick=now;
    if (syn7000 && result->observedSyn==NONE645) result->observedSyn=elapsed();
}
static void t640_control(ClockMarks *tm,U now,U status,U kind,U n) {
    (void)tm; (void)now;
    if (status!=P60_TIMEOUT || kind || n) problem(22);
}

/* A virtual, single-threaded cooperative scheduler. Called ONLY during the
 * empty control read's sleep. No callback or concurrent invocation of pump633. */
static void service645(void) {
    U t=GetTickCount();
    int rc=pump633(&bus,RX645,TX645,t,0);
    if (rc!=0 && rc!=1) problem(26);
    t640_sample(0,t);
    ++result->serviced;
}

int run645(const Options *args,const B *fixture,U len,Result *dest) {
    if (!args || !dest || !fixture || !len || len>512 || state!=1 ||
        args->tick<5 || args->tick>16 || args->retire>30 || args->shortPoll>1 ||
        args->fromEnd>1 || args->outCost>1500 || args->service>1 ||
        args->warmLimit<25 || args->warmLimit>300 ||
        args->gate>2 || args->firstWork>20 || args->markerCost>100 ||
        (args->inAfter!=NONE645 && args->inAfter>60000) ||
        (args->outAfter!=NONE645 && args->outAfter>60000) || args->lifetime>60000)
        return -1;
#ifdef FIXED645
    if (args->warmLimit!=25) return -2;
#else
    offlineLimit645=args->warmLimit;
#endif
    cfg=*args; result=dest;
    memset(result,0,sizeof(*result));
    result->magic=645; result->size=sizeof(*result);
    result->observedSyn=NONE645;
    simTime=cfg.origin; poll627=cfg.shortPoll;
    offeredFrame=fixture; frameLen=len;
    ctrlPending=offered=finishing=0; move=0;
    ClockMarks timing={cfg.origin,0,0}, *tm=&timing;
    Counts counts={0}, *p=&counts;
    Snapshot snapshot={0}, *snap=&snapshot;
    U errors=0,*cleanup=&errors,in=RX645,out=TX645;
    const Host633 *f=&bus;
    void *v=0;
    /* Host loop with clock-only control stubs and selectable startup and
     * timer predicates. The ready time is t=0. */
#include "loop645.inc"
    result->stopAt=elapsed(); finishing=1;
    int stopped=pump633(f,in,out,GetTickCount(),1);
    result->endAt=elapsed();
    if (stopped!=2 || ctrlPending || move || pending || state!=2) problem(23);
    if (p->lwErr || errors || p->ncmStartCount!=result->starts) problem(24);
    if (!result->starts || tm->startAtMs!=result->at[0] ||
        tm->startDoneMs-tm->startAtMs!=cfg.markerCost) problem(25);
    return (int)result->error;
}
