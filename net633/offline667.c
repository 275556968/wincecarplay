/* RAM-only 6.67 M4 transport fixture. Not in the SD build. */
#if !defined(OFFLINE667) || defined(NET649) || defined(NET651)
#error Transport fixture must not link the application
#endif
#include "port.c"

/* Write a zero-filled application reply on an established PCB. flags:
 * 1=temporarily zero snd_buf, 4=first reply marker, 8=Pair-Setup M4 marker. */
int fixture667(unsigned remote, unsigned length, unsigned flags) {
    static const u8_t plain[2048] = {0};
    for (struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next) {
        if (p->remote_port != remote || p->state != ESTABLISHED) continue;
        if (!length || length > sizeof plain) return -1;
        unsigned oldbuf = p->snd_buf;
        if (flags & 1) p->snd_buf = 0;
        if (flags & 8) m4Pending667 = 1;
        write653(p, plain, (u16_t)length, (flags & 4) != 0);
        m4Pending667 = 0;
        if (flags & 1) p->snd_buf = oldbuf;
        return 0;
    }
    return -2;
}
