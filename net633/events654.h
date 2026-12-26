/* Single-owner, read-only tap. Each NTB datagram has its own observation;
 * no PCB pointer is carried across input. Only counters survive the call. */
#ifndef CEPROBE_EVENTS654_H
#define CEPROBE_EVENTS654_H
#include "events654_fields.h"
enum { ROW654 = D654_PayNo-D654_PostNo };
_Static_assert(EVENTS654_BASE==DELIVERY653_BASE+DELIVERY653_COUNT &&
               ROW654==12 && D654_RstNo==2*ROW654 && EVENTS654_COUNT==3*ROW654,
               "6.54 event layout");
static unsigned d654[EVENTS654_COUNT], resetErrors654;
static void reset654(void) {
    memset(d654,0,sizeof d654);
    resetErrors654=0;
}
typedef struct {
    unsigned slots,bytes,lost,resets,closed;
    const u8_t *ip,*tcp;
} Input654;

/* Independent IPv6 TCP checksum over the original datagram (no Ethernet pad).
 * Byte reads also handle unaligned NTB offsets. No packet is altered. */
static unsigned check654(const u8_t *ip,const u8_t *tcp,unsigned n) {
    unsigned sum=6+n;
    for(unsigned i=8;i<40;i+=2) sum+=be16_653(ip+i);
    for(;n>=2;tcp+=2,n-=2) sum+=be16_653(tcp);
    if(n) sum+=(unsigned)tcp[0]<<8;
    while(sum>>16) sum=(sum&65535u)+(sum>>16);
    return sum==65535u ? 1u : 2u;
}
static const struct tcp_pcb *lookup654(const u8_t *ip,const u8_t *tcp) {
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next)
        if(p->local_port==7000 && p->remote_port==be16_653(tcp) &&
           IP_IS_V6(&p->local_ip) && IP_IS_V6(&p->remote_ip) &&
           !memcmp(ip+24,ip_2_ip6(&p->local_ip)->addr,16) &&
           !memcmp(ip+8,ip_2_ip6(&p->remote_ip)->addr,16)) return p;
    return 0;
}
/* Called immediately after segment652. Count only target frames with a valid
 * header length. Post means accepted before input, not during the same ACK. */
static void before654(Input654 *e,const u8_t *ip,const u8_t *tcp,unsigned n) {
    if(n<20 || be16_653(tcp+2)!=7000 ||
       memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) return;
    unsigned head=(tcp[12]>>4)*4u;
    if(head<20 || head>n) return;
    unsigned len=n-head;
    if(accepted && !d654[D654_PostNo]) e->slots|=1;
    if(len && !d654[D654_PayNo]) e->slots|=2;
    if((tcp[13]&4) && !d654[D654_RstNo]) e->slots|=4;
    if(!e->slots) return;
    e->ip=ip;e->tcp=tcp;e->bytes=d652[D652_RecvBytes];e->lost=d652[D652_Lost];
    e->resets=resetErrors654;e->closed=d652[D652_PeerClose];
    const struct tcp_pcb *p=lookup654(ip,tcp);
    unsigned pos=0,check=check654(ip,tcp,n);
    if(p) {
        u32_t delta=seq653(tcp)-p->rcv_nxt;
        pos=!delta ? 1 : (delta>=0x80000000u ? 2 : 3);
    }
    for(unsigned i=0;i<3;i++) if(e->slots&(1u<<i)) {
        unsigned *row=d654+i*ROW654;
        row[D654_PostNo]=d652[D652_Empty]+d652[D652_PaySeg];
        row[D654_PostMs]=now652();
        row[D654_PostFlags]=tcp[13];
        row[D654_PostLen]=len;
        row[D654_PostCheck]=check;
        row[D654_PostBefore]=p?(unsigned)p->state:0;
        row[D654_PostPos]=pos;
    }
}
/* The pbuf owns a copy. Re-match against the unchanged, still-owned RX
 * buffer. No dereference of the old PCB. ERR_OK alone is not acceptance. */
static void after654(const Input654 *e,unsigned result) {
    if(!e->slots) return;
    const struct tcp_pcb *p=lookup654(e->ip,e->tcp);
    for(unsigned i=0;i<3;i++) if(e->slots&(1u<<i)) {
        unsigned *row=d654+i*ROW654;
        row[D654_PostInput]=result;
        row[D654_PostAfter]=p?(unsigned)p->state:0;
        row[D654_PostDelivered]=d652[D652_RecvBytes]-e->bytes;
        row[D654_PostError]=resetErrors654!=e->resets?1u:(d652[D652_Lost]!=e->lost?2u:0u);
        row[D654_PostClose]=d652[D652_PeerClose]!=e->closed;
    }
}
#endif
