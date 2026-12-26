#ifndef TOUCH681_NET_H
#define TOUCH681_NET_H
/* Single consumer: only pump633's lwIP context may write the event connection.
   A successful tcp_write is NOT an acknowledgement by the phone. */
#include "touch681_body.h"

static inline size_t touch681_plain(unsigned char *dst, unsigned seq, unsigned cmd) {
    static const char a[]="POST /command RTSP/1.0\r\n"
        "Content-Type: application/x-apple-binary-plist\r\nContent-Length: ";
    static const char b[]="\r\nCSeq: ";
    unsigned x=t681_x(cmd), y=t681_y(cmd);
#ifdef NET696
    /* Scale 800x480 screen coordinates into the active /info HID Logical Maximum (W-1, H-1).
       Uses exact reciprocal multiplies (zero runtime division helper needed in driver DLL). */
    extern unsigned port696_active_info_res_mode(void);
    unsigned irm = port696_active_info_res_mode();
    if (irm == 2u) {
        /* 640x384 = 4/5 */
        x = ((x * 4u + 2u) * 52429u) >> 18;
        y = ((y * 4u + 2u) * 52429u) >> 18;
        if (x > 639u) x = 639u;
        if (y > 383u) y = 383u;
    } else if (irm == 3u) {
        /* 480x288 = 3/5 */
        x = ((x * 3u + 2u) * 52429u) >> 18;
        y = ((y * 3u + 2u) * 52429u) >> 18;
        if (x > 479u) x = 479u;
        if (y > 287u) y = 287u;
    } else if (irm == 4u) {
        /* 400x240 = 1/2 */
        x >>= 1;
        y >>= 1;
        if (x > 399u) x = 399u;
        if (y > 239u) y = 239u;
    }
#endif
    size_t n=sizeof(a)-1u;
    unsigned char *slot;
    _Static_assert(sizeof(a)+sizeof(b)+24u+sizeof(hid681_body)<=256u,"HID command budget");
    _Static_assert(HID681_AT+12u<=sizeof(hid681_body),"HID slot bounds");
    memcpy(dst,a,n);
    n+=cmd678_put_u32((char*)dst+n,sizeof(hid681_body));
    memcpy(dst+n,b,sizeof(b)-1u); n+=sizeof(b)-1u;
    n+=cmd678_put_u32((char*)dst+n,seq);
    memcpy(dst+n,"\r\n\r\n",4); n+=4;
    memcpy(dst+n,hid681_body,sizeof(hid681_body));
    slot=dst+n+HID681_AT;
    slot[1]=(unsigned char)(t681_kind(cmd)<=T681_MOVE);
    slot[2]=(unsigned char)x;slot[3]=(unsigned char)(x>>8);
    slot[4]=(unsigned char)y;slot[5]=(unsigned char)(y>>8);
    return n+sizeof(hid681_body);
}

/* The existing 6.80 session owns event framing. Never roll back, skip or reseal
   a rejected record. Errors after framing retire this event connection. */
static int touch681_write(unsigned cmd) {
    uint8_t plain[256], wire[280];
    size_t pn=touch681_plain(plain,++cmd678.ev_cseq,cmd);
    size_t wn=cmd680_seal_ev_frame(&cmd678,plain,pn,wire,sizeof(wire));
    int ok=wn && tcp_write(evPcb678,wire,(u16_t)wn,TCP_WRITE_FLAG_COPY)==ERR_OK;
    cmd678_wipe_mem(plain,sizeof(plain));
    cmd678_wipe_mem(wire,sizeof(wire));
    if(!ok)return -1;
    return tcp_output(evPcb678)==ERR_OK?1:2;
}
static inline Touch681 *touch681_link(void) {
    VidRing680 *r=scr676.vid_ring;
    return r && r->magic==VID680_MAGIC && r->input681.magic==T681_MAGIC ? &r->input681:0;
}
static void touch681_discard(Touch681 *t) {
    unsigned gen,at;
    for(unsigned i=0;i<T681_CAP;i++){
        if(!t681_take(t,&gen,&at))break;
        M681(t,Discard)++;
    }
}
/* A screen change on the same event socket needs a release. An event socket
   change must never inherit even a release from the preceding session. */
static void touch681_reset(int same_event) {
    Touch681 *t=touch681_link();
    if(!t)return;
    if(t->ready) {
        InterlockedCompareExchange(&t->ready,0u,t->ready);
        M681(t,Resets)++;
    }
    unsigned g=t->epoch+1u;
    t->epoch=g?g:1u;
    if(t->wire && same_event) t->release=1;
    else {
        if(t->wire)M681(t,ResetDown)++;
        t->release=0;t->wire=0;
    }
    touch681_discard(t);
}
static void touch681_pump(int valid,int stop) {
    Touch681 *t=touch681_link();
    unsigned cmd,kind,gen=0,at=0,now;
    if(!t)return;
    if(stop || t->closing || scr676.vid_ring->stop_flag) {
        if(t->wire)M681(t,HeldWire)=1;
        if(t->ready || t->wire || t->rd!=t->wr)touch681_reset(1);
        valid=0;
    }
    if(!valid && t->ready)touch681_reset(1);
    if(!evPcb678 || !cmd678.ev_key_ready) {
        if(t->release)touch681_reset(0);
        return;
    }
    if(!t->release) {
        if(!valid)return;
        if(!t->ready) {
            if(!t->epoch)t->epoch=1;
            M681(t,ReadyCount)++;
            if(!M681(t,ReadyAt))M681(t,ReadyAt)=t681_ms(t);
            InterlockedCompareExchange(&t->ready,t->epoch,0u);
        }
        if(t->wr==t->rd)return;
    }
    /* Backpressure is tested before consuming or building any event. */
    if(tcp_sndbuf(evPcb678)<280u || tcp_sndqueuelen(evPcb678)>=TCP_SND_QUEUELEN-1u) {
        M681(t,Busy)++;return;
    }
    if(t->release)cmd=t681_code(T681_CANCEL,t681_x(t->wire),t681_y(t->wire));
    else {
        cmd=t681_take(t,&gen,&at);
        if(!cmd)return;
        if(gen!=t->epoch) { M681(t,OldEpoch)++; M681(t,Discard)++;return; }
        now=t681_ms(t);
        t681_max(&M681(t,QueueMax),now-at);
        /* A late UP must still release an already sent DOWN. */
#ifdef NET684
        if(now-at>4000u && t681_kind(cmd)<=T681_MOVE) {
#else
        if(now-at>2000u && t681_kind(cmd)<=T681_MOVE) {
#endif
            M681(t,Expired)++;M681(t,Discard)++;return;
        }
    }
    kind=t681_kind(cmd);
    if(kind<T681_DOWN || kind>T681_CANCEL || t681_x(cmd)>799u || t681_y(cmd)>479u ||
       ((kind==T681_DOWN)!=(t->wire==0u))) {
        M681(t,BadSeq)++;M681(t,Discard)++;
        if(t->wire)t->release=1u;
        return;
    }
    int rc=touch681_write(cmd);
    if(rc<0) {
        M681(t,WriteErr)++;
        struct tcp_pcb *old=evPcb678;
        touch681_reset(0);
        if(old) {
            evPcb678=0;
            cmd678_on_ev_close(&cmd678);
            tcp_err(old,0);
            tcp_abort(old);
        }
        return;
    }
    t->wire=kind<=T681_MOVE?cmd:0u;
    t->release=0;
    t->v[I681_TxDown+kind-1u]++;
    if(!M681(t,WriteAt))M681(t,WriteAt)=t681_ms(t);
    if(rc==1)M681(t,OutputOk)++;else M681(t,OutErr)++;
}
#endif
