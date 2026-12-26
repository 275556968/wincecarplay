#ifndef TOUCH681_H
#define TOUCH681_H

/* Only part of the private 6.81 video mapping. No pointers, sockets, keys or Win32
   objects cross the process boundary. Timestamps use one system tick origin. */
#include <stdint.h>
extern unsigned InterlockedCompareExchange(volatile unsigned *,unsigned,unsigned);
extern unsigned GetTickCount(void);
#define T681_MAGIC 0x54433681u
#define T681_CAP 64u
#define T681_ROWS(R) \
    R(Ui, WinDown, WinMove, WinUp, Down, Move, Up, Cancel, Outside) \
    R(Local, Ask, Back, Confirm, Hidden, Stale, Lost, NotReady, Full) \
    R(In, EnDown, EnMove, EnUp, EnCancel, Merged, MoveDrop, Peak, HeldStop) \
    R(Pipe, ReadyCount, Resets, Taken, Discard, BadSeq, WriteErr, Busy, OutErr) \
    R(Tx, TxDown, TxMove, TxUp, TxCancel, HeldWire, ResetDown, QueueMax, OutputOk) \
    R(Ms, FrameAt, InputAt, WriteAt, GotAt, ShownAt, CloseAt, ReadyAt, LastRenderAt) \
    R(Flow, BeforeBytes, AfterBytes, BeforeFrames, AfterFrames, BeforeRender, AfterRender, FrameWait, MaxRxGap) \
    R(Cost, DecN, DecSum, RenN, RenSum, PollMax, UiGap, LagMax, IdleMax) \
    R(State, RectErr, BarPaint, Capture, Cancelled, OldEpoch, Expired, PutErr, UiClosed)
#define T681_ENUM(row,a,b,c,d,e,f,g,h) I681_##a,I681_##b,I681_##c,I681_##d,I681_##e,I681_##f,I681_##g,I681_##h,
enum { T681_ROWS(T681_ENUM) I681_COUNT };
#undef T681_ENUM
enum { T681_DOWN=1, T681_MOVE, T681_UP, T681_CANCEL };
typedef struct { volatile unsigned code, tick, gen; } InputSlot681;
typedef struct {
    volatile unsigned magic, origin, epoch, ready, wr, rd;
    volatile unsigned wire, release, closing, lastRx;
    volatile unsigned at[8], scene[8], post[8];
    volatile unsigned v[I681_COUNT];
    InputSlot681 q[T681_CAP];
} Touch681;
_Static_assert(I681_COUNT==72 && sizeof(Touch681)==1192u,"6.81 input ABI");
#define M681(t,k) ((t)->v[I681_##k])
static inline unsigned t681_load(volatile unsigned *p) {
    return InterlockedCompareExchange(p,0u,0u);
}
static inline unsigned t681_ms(const Touch681 *t) {
    unsigned d=GetTickCount()-t->origin; /* zero means absent in reports */
    return d?d:1u;
}
static inline void t681_max(volatile unsigned *p,unsigned v) { if(*p<v)*p=v; }
static inline unsigned t681_kind(unsigned cmd) { return cmd>>24; }
static inline unsigned t681_x(unsigned cmd) { return (cmd>>10)&1023u; }
static inline unsigned t681_y(unsigned cmd) { return cmd&1023u; }
static inline unsigned t681_code(unsigned k,unsigned x,unsigned y) {
    return (k<<24)|(x<<10)|y;
}
/* SPSC. wr is written by the UI, rd by the USB owner. A last MOVE may
   be replaced only until the consumer has atomically claimed its code.
   Keep the original timestamp so a backlog cannot look fresh forever.
   Never take the last free slot except for a release. */
static inline int t681_put(Touch681 *t,unsigned gen,unsigned kind,unsigned x,unsigned y) {
    unsigned wr,rd,n,code; InputSlot681 *s;
    if(!t || t->magic!=T681_MAGIC) return 0;
    if(!gen || t681_load(&t->ready)!=gen || t->closing) {
        M681(t,NotReady)++; return 0;
    }
    if(kind<T681_DOWN || kind>T681_CANCEL || x>799u || y>479u) {
        M681(t,PutErr)++;return 0;
    }
    wr=t->wr;rd=t681_load(&t->rd);n=wr-rd;
    code=t681_code(kind,x,y);
    if(kind==T681_MOVE && n && n<=T681_CAP) {
        unsigned old;
        s=&t->q[(wr-1u)&(T681_CAP-1u)];
        old=t681_load(&s->code);
        if(t681_kind(old)==T681_MOVE && s->gen==gen &&
           InterlockedCompareExchange(&s->code,code,old)==old) {
            M681(t,Merged)++;return 1;
        }
    }
    if(n>=T681_CAP || (n==T681_CAP-1u && kind<=T681_MOVE)) {
        if(kind==T681_MOVE) M681(t,MoveDrop)++;
        else M681(t,Full)++;
        return 0;
    }
    s=&t->q[wr&(T681_CAP-1u)];
    s->gen=gen;s->tick=t681_ms(t);s->code=code;
    InterlockedCompareExchange(&t->wr,wr+1u,wr);
    t->v[I681_EnDown+kind-1u]++;
    t681_max(&M681(t,Peak),n+1u);
    return 1;
}
static inline unsigned t681_take(Touch681 *t,unsigned *gen,unsigned *tick) {
    unsigned r=t->rd,w=t681_load(&t->wr),code;
    InputSlot681 *s;
    if(r==w || w-r>T681_CAP)return 0;
    s=&t->q[r&(T681_CAP-1u)];
    code=t681_load(&s->code);
    if(!code || InterlockedCompareExchange(&s->code,0u,code)!=code)return 0;
    *tick=s->tick;*gen=s->gen;
    s->tick=s->gen=0;
    InterlockedCompareExchange(&t->rd,r+1u,r);
    M681(t,Taken)++;
    return code;
}
static inline void t681_measure_rx(Touch681 *t,unsigned bytes,unsigned frames) {
    unsigned now=t681_ms(t);
    if(t->lastRx)t681_max(&M681(t,MaxRxGap),now-t->lastRx);
    t->lastRx=now;
    if(M681(t,WriteAt)) {
        M681(t,AfterBytes)+=bytes; M681(t,AfterFrames)+=frames;
        if(frames && !M681(t,GotAt))M681(t,GotAt)=now;
    } else {
        M681(t,BeforeBytes)+=bytes; M681(t,BeforeFrames)+=frames;
    }
}
#endif
