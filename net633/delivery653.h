/* 6.53: follow the first non-empty application reply, not the first TCP
 * packet. No payload, addresses, ports, sequence numbers or PCB pointers
 * are retained. All work runs synchronously on the single-owner pump. */
#ifndef CEPROBE_DELIVERY653_H
#define CEPROBE_DELIVERY653_H
#include "delivery653_fields.h"
_Static_assert(DELIVERY653_BASE==FIRST652_BASE+FIRST652_COUNT,"stats overlap");
#ifdef NET669
#define LIMIT653 4096u
#else
#define LIMIT653 2048u
#endif
#ifdef NET649
_Static_assert(sizeof n649OutBuf<=LIMIT653,"reply observation too small");
extern unsigned wall653(void);
#else
/* Transport-only simulator has no WinCE clock. */
static unsigned wall653(void){return previous;}
#endif

static unsigned d653[DELIVERY653_COUNT], written653;
#ifdef NET667
#define LIMIT667 2048u
typedef struct { unsigned off, len; } Range667;
static Range667 m4Ranges667[sizeof tx / sizeof tx[0]];
static u8_t m4Covered667[LIMIT667 / 8];
static unsigned m4Start667, m4End667, m4Tracked667, m4Pending667;
static unsigned acked667;
#endif
#ifdef NET656
static unsigned acked656, pvM4End656, pvM4Pending656;
#endif
#ifdef NET657
static unsigned m6End657, m6Pending657;
#endif
static u8_t covered653[LIMIT653/8];
/* Same lifetime as each outbound NTB, even if a connection closes first. */
typedef struct {unsigned off,len;} Range653;
static Range653 ranges653[sizeof tx / sizeof tx[0]];

static void reset653(void) {
    written653=0;
#ifdef NET667
    memset(st667,0,sizeof st667);
    memset(m4Ranges667,0,sizeof m4Ranges667);
    memset(m4Covered667,0,sizeof m4Covered667);
    m4Start667=m4End667=m4Tracked667=m4Pending667=0;
    acked667=0;
#endif
#ifdef NET656
    acked656=0; pvM4End656=0; pvM4Pending656=0;
#endif
#ifdef NET657
    m6End657=0; m6Pending657=0;
#endif
    memset(d653,0,sizeof d653);
    memset(covered653,0,sizeof covered653);
    memset(ranges653,0,sizeof ranges653);
}

static unsigned be16_653(const u8_t *b){return ((unsigned)b[0]<<8)|b[1];}
static u32_t seq653(const u8_t *tcp){
    return ((u32_t)be16_653(tcp+4)<<16)|be16_653(tcp+6);
}

/* Only called for validated header lengths and active tuple matches from
 * segment652. This comparison precedes checksum and receive-window checks. */
static void position653(const struct tcp_pcb *p,const u8_t *tcp,unsigned pay) {
    u32_t delta=seq653(tcp)+((tcp[13]&2u)!=0)-p->rcv_nxt;
    if(!delta) ++d653[D653_RxNext];
    else if(delta<0x80000000u) ++d653[D653_RxAhead];
    else if(0u-delta>=pay) ++d653[D653_RxOld];
    else ++d653[D653_RxOverlap];
}

/* Only this PCB gets this callback. lwIP reports bytes released by ACK,
 * not the number of incoming ACK packets or application acceptance. */
static err_t sent653(void *arg,struct tcp_pcb *p,u16_t count) {
    unsigned left=d653[D653_GenLen]-d653[D653_AckBytes];
    if(count && left) {
        if(!d653[D653_AckCalls]++) d653[D653_AckMs]=now652();
        d653[D653_AckBytes]+=count<left?count:left;
        if(count>=left) d653[D653_AckDoneMs]=now652();
    }
#ifdef NET667
    acked667+=count;
    if(m4Tracked667 && m4End667) {
        unsigned upto=acked667>m4End667?m4End667:acked667;
        unsigned got=upto>m4Start667?upto-m4Start667:0;
        unsigned old=st667[P667_AckBytes];
        if(got>old) {
            if(!old) pair667_set(P667_AckFirstMs,now652());
            st667[P667_AckCalls]++;
            pair667_set(P667_AckBytes,got);
            if(got==m4End667-m4Start667)
                pair667_set(P667_AckDoneMs,now652());
        }
    }
#endif
#ifdef NET656
    acked656+=count;
#ifdef NET657
    if(m6End657 && acked656>=m6End657 && !pair657_stats()[P657_M6Acked]) {
        pair657_set(P657_M6Acked,1);
        pair657_set(P657_M6AckMs,now652());
    }
#endif
    if(pvM4End656 && acked656>=pvM4End656 && !pair656_stats()[P656_PvM4Acked]) {
        pair656_set(P656_PvM4Acked,1);
        pair656_set(P656_PvM4AckMs,now652());
#ifdef NET657
        pair657_set(P657_LiveWndAck,(unsigned)p->rcv_wnd);
#endif
    }
#endif
    return ERR_OK;
}

/* Same write flags and output policy as 6.52. Never replace an existing
 * callback or attribute earlier outstanding data to the observed reply. */
static void write653(struct tcp_pcb *p,const void *bytes,u16_t n,unsigned isM2) {
    int first=!d653[D653_GenLen];
#ifdef NET667
    unsigned isM4=m4Pending667;
    m4Pending667=0;
    if(isM4) {
        pair667_set(P667_WriteMs,now652());
        pair667_set(P667_WriteLen,n);
        pair667_set(P667_PreUnacked,(unsigned)(p->snd_lbb-p->lastack));
        pair667_set(P667_PcbSndBuf,(unsigned)p->snd_buf);
    }
#endif
    if(first) {
        d653[D653_GenLen]=n;
        d653[D653_IsM2]=!!isM2;
        d653[D653_GenMs]=now652();
        d653[D653_GenWorkMs]=wall653()-previous;
        d653[D653_Untracked]=n>LIMIT653 || p->sent || p->lastack!=p->snd_lbb;
    }
#ifdef NET656
    pair656_inc(P656_RespCalls);
#endif
    err_t rc=tcp_write(p,bytes,n,TCP_WRITE_FLAG_COPY);
#ifdef NET667
    if(isM4) {
        pair667_set(P667_WriteOk,rc==ERR_OK);
        pair667_set(P667_WriteErr,rc==ERR_OK?0u:(unsigned)(-rc));
        if(rc==ERR_OK && d653[D653_GenLen] && !d653[D653_Untracked] && p->sent==sent653) {
            m4Tracked667=1;
            m4Start667=written653;
            m4End667=written653+n;
            pair667_set(P667_WriteTracked,1);
        } else {
            m4Tracked667=0;
            m4Start667=m4End667=0;
        }
    }
#endif
    if(first) {
        d653[D653_WriteOK]=rc==ERR_OK;
        d653[D653_WriteErr]=(unsigned)(-rc);
    }
#ifdef NET656
    if(rc==ERR_OK) {
        pair656_inc(P656_RespWriteOk);
        if(pvM4Pending656) pair656_set(P656_PvM4WriteOk,1);
    } else if(!pair656_stats()[P656_RespWriteErr]) {
        pair656_set(P656_RespWriteErr,(unsigned)(-rc));
    }
#endif
    if(rc!=ERR_OK) {
#ifdef NET656
        pvM4Pending656=0;
#endif
#ifdef NET657
        m6Pending657=0;
#endif
        return;
    }
    if(first && !d653[D653_Untracked]) tcp_sent(p,sent653);
    if(p->sent==sent653) written653+=n;
#ifdef NET657
    if(m6Pending657) {
        m6End657=written653;
        pair657_set(P657_M6SeqEnd,m6End657);
    }
#endif
#ifdef NET656
    if(pvM4Pending656) {
        pvM4End656=written653;
        pair656_set(P656_PvM4SeqEnd,pvM4End656);
#ifdef NET657
        pair657_set(P657_LiveWndM4,(unsigned)p->rcv_wnd);
#endif
    }
#endif
    rc=tcp_output(p);
#ifdef NET667
    if(isM4) {
        pair667_set(P667_OutputMs,now652());
        pair667_set(P667_OutputOk,rc==ERR_OK);
        pair667_set(P667_OutputErr,rc==ERR_OK?0u:(unsigned)(-rc));
    }
#endif
    if(first) {
        d653[D653_OutputOK]=rc==ERR_OK;
        d653[D653_OutputErr]=(unsigned)(-rc);
    }
#ifdef NET656
    if(rc==ERR_OK) {
        if(pvM4Pending656) pair656_set(P656_PvM4OutOk,1);
    } else if(!pair656_stats()[P656_RespOutErr]) {
        pair656_set(P656_RespOutErr,(unsigned)(-rc));
    }
    pvM4Pending656=0;
#endif
#ifdef NET657
    m6Pending657=0;
#endif
}

/* Match only TCP data emitted by the watched PCB. Derive the relative
 * position afresh, including after a wrap. A later write can be coalesced
 * with the first, so attribute only the intersection. No FIN guesswork. */
static void emitted653(unsigned slot,const u8_t *eth,unsigned size) {
    Range653 *r=&ranges653[slot];
    r->len=0;
    if(!written653 || size<75 || be16_653(eth+12)!=0x86dd) return;
    const u8_t *ip=eth+14,*tcp=ip+40;
    unsigned n=be16_653(ip+4),head=(tcp[12]>>4)*4u;
    if((ip[0]>>4)!=6 || ip[6]!=6 || n>size-54 || head<20 || head>=n ||
       (tcp[13]&6u)) return;
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next) {
        if(p->sent!=sent653 || p->local_port!=be16_653(tcp) ||
           p->remote_port!=be16_653(tcp+2) || !IP_IS_V6(&p->local_ip) ||
           !IP_IS_V6(&p->remote_ip) ||
           memcmp(ip+8,ip_2_ip6(&p->local_ip)->addr,16) ||
           memcmp(ip+24,ip_2_ip6(&p->remote_ip)->addr,16)) continue;
        if(p->flags&TF_FIN) {++d653[D653_TailSkip];return;}
        u32_t offset=seq653(tcp)-(p->snd_lbb-written653);
        if(offset>=d653[D653_GenLen]) return;
        unsigned left=d653[D653_GenLen]-offset;
        r->off=offset; r->len=n-head<left?n-head:left;
        ++d653[D653_Queued];
        return;
    }
}

#ifdef NET667
/* Attribute only the observed M4 stream range. Repeated transmissions are
 * counted per frame but never inflate unique USB-completed bytes. */
static void emitted667(unsigned slot,const u8_t *eth,unsigned size) {
    if(slot>=sizeof tx/sizeof tx[0]) return;
    Range667 *r=&m4Ranges667[slot];
    r->len=0;
    if(!m4Tracked667 || !m4End667 || size<75 || be16_653(eth+12)!=0x86dd) return;
    const u8_t *ip=eth+14,*tcp=ip+40;
    unsigned n=be16_653(ip+4),head=(tcp[12]>>4)*4u;
    if((ip[0]>>4)!=6 || ip[6]!=6 || n>size-54 || head<20 || head>=n ||
       (tcp[13]&6u)) return;
    unsigned pay=n-head;
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next) {
        if(p->sent!=sent653 || p->local_port!=be16_653(tcp) ||
           p->remote_port!=be16_653(tcp+2) || !IP_IS_V6(&p->local_ip) ||
           !IP_IS_V6(&p->remote_ip) ||
           memcmp(ip+8,ip_2_ip6(&p->local_ip)->addr,16) ||
           memcmp(ip+24,ip_2_ip6(&p->remote_ip)->addr,16)) continue;
        if(p->flags&TF_FIN) return;
        u32_t off=seq653(tcp)-(p->snd_lbb-written653);
        unsigned lo=off, hi=off+pay;
        if(lo<m4End667 && hi>m4Start667) {
            unsigned a=lo>m4Start667?lo:m4Start667;
            unsigned b=hi<m4End667?hi:m4End667;
            r->off=a-m4Start667; r->len=b-a;
            if(!st667[P667_EmitCount]) pair667_set(P667_EmitFirstMs,now652());
            st667[P667_EmitCount]++;
            st667[P667_EmitBytes]+=b-a;
        }
        return;
    }
}

static void submitted667(unsigned slot,unsigned ok) {
    if(slot>=sizeof tx/sizeof tx[0] || !m4Ranges667[slot].len) return;
    if(!ok) {
        st667[P667_OutError]++;
        m4Ranges667[slot].len=0;
        return;
    }
    if(!st667[P667_SubmitMs]) pair667_set(P667_SubmitMs,now652());
}

static void completed667(unsigned slot,unsigned cancel,unsigned valid,unsigned count) {
    if(slot>=sizeof tx/sizeof tx[0]) return;
    Range667 *r=&m4Ranges667[slot];
    if(!r->len) return;
    unsigned off=r->off, len=r->len;
    r->len=0;
    if(cancel) {st667[P667_OutCancel]++;return;}
    if(!valid) {st667[P667_OutError]++;return;}
    if(count!=txlen[slot]) {st667[P667_OutShort]++;return;}
    if(!st667[P667_UsbFirstMs]) pair667_set(P667_UsbFirstMs,now652());
    st667[P667_UsbFrames]++;
    for(unsigned i=off;i<off+len && i<LIMIT667;++i) {
        unsigned bit=1u<<(i&7);
        if(!(m4Covered667[i>>3]&bit)) {
            m4Covered667[i>>3]|=bit;
            st667[P667_UsbBytes]++;
        }
    }
    if(m4End667>m4Start667 && st667[P667_UsbBytes]==m4End667-m4Start667 &&
       !st667[P667_UsbDoneMs])
        pair667_set(P667_UsbDoneMs,now652());
}
#endif

static void submitted653(unsigned slot,unsigned ok) {
    Range653 *r=&ranges653[slot];
    if(!r->len) return;
    if(!ok) {++d653[D653_Error];r->len=0;return;}
    if(!d653[D653_Submitted]++) {
        d653[D653_SubmitMs]=now652();
        d653[D653_SubmitWorkMs]=wall653()-previous;
    }
}

/* Credit coverage only for fully completed USB OUT transfers. Repeated
 * ranges increase FullBytes but never inflate UniqueBytes. */
static void completed653(unsigned slot,unsigned cancel,unsigned valid,unsigned count) {
    Range653 *r=&ranges653[slot];
    if(!r->len) return;
    if(cancel) ++d653[D653_Cancel];
    else if(!valid) ++d653[D653_Error];
    else if(count!=txlen[slot]) ++d653[D653_Short];
    else {
        if(!d653[D653_Full]++) d653[D653_FullMs]=now652();
        d653[D653_FullBytes]+=r->len;
        for(unsigned i=r->off;i<r->off+r->len;++i) {
            unsigned bit=1u<<(i&7);
            if(!(covered653[i>>3]&bit)) {
                covered653[i>>3]|=bit;
                if(++d653[D653_UniqueBytes]==d653[D653_GenLen])
                    d653[D653_CoverMs]=now652();
            }
        }
    }
    r->len=0;
}
#endif
