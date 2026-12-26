/* RAM-only transport control for test_net653.py. Not in the SD build. */
#if !defined(OFFLINE653) || defined(NET649) || defined(NET651)
#error Transport fixtures must not link the application
#endif
#include "port.c"

/* Invoke the identical output path with zero-filled synthetic data and
 * no application dependency. Flags: 1=no send buffer, 2=no link queue,
 * 4=first reply type marker. Reset fault injection before returning. */
int fixture653(unsigned remote,unsigned length,unsigned flags) {
    static const u8_t plain[2048]={0};
    for(struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next) {
        if(p->remote_port!=remote || p->state!=ESTABLISHED) continue;
        if(!length || length>sizeof plain) return -1;
        unsigned oldbuf=p->snd_buf,oldqueue=ntx;
        if(flags&1) p->snd_buf=0;
        if(flags&2) ntx=8;
#ifdef NET653
        write653(p,plain,(u16_t)length,flags&4);
#else
        if(tcp_write(p,plain,(u16_t)length,TCP_WRITE_FLAG_COPY)==ERR_OK)
            tcp_output(p);
#endif
        if(flags&1) p->snd_buf=oldbuf;
        if(flags&2) ntx=oldqueue;
        return 0;
    }
    return -2;
}
