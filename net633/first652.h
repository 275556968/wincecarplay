/* Passive IPv6/TCP accounting for the single-owner pump. No new clock reads,
 * pbuf copies, allocations or I/O. Never keep addresses, ports, sequence numbers,
 * packet bytes or PCB pointers. Timing origin is the first pump of this boot. */
#ifndef CEPROBE_FIRST652_H
#define CEPROBE_FIRST652_H
#include "first652_fields.h"
static unsigned d652[FIRST652_COUNT], epoch652;

static unsigned now652(void) { return clock_ms-epoch652; }

static void reset652(void) {
    memset(d652,0,sizeof d652);
    epoch652=clock_ms;
}

/* Sample active server PCBs; a bit is an observed lwIP state, not a flow id.
 * Exclude forced teardown. Multiple PCBs can contribute the same state. */
static void states652(void) {
    unsigned mask=0,active=0;
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next) {
        if(p->local_port!=7000 || !IP_IS_V6(&p->local_ip)) continue;
        ++active;
        if((unsigned)p->state<32) mask|=1u<<(unsigned)p->state;
    }
    if(active>d652[D652_PeakActive]) d652[D652_PeakActive]=active;
    if(mask!=d652[D652_LastStateMask]) {
        d652[D652_StateChanges]++;
        d652[D652_LastStateMs]=now652();
        d652[D652_LastStateMask]=mask;
        d652[D652_StateMask]|=mask;
    }
}

/* Invoked before ethernet_input. Only one netif is active in this transport.
 * A match is not evidence of checksum validation or delivery. */
#ifdef NET653
static void position653(const struct tcp_pcb *,const u8_t *,unsigned);
#endif
static int matched652(const u8_t *ip,const u8_t *tcp,unsigned pay) {
    unsigned sport=((unsigned)tcp[0]<<8)|tcp[1];
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next)
        if(p->local_port==7000 && p->remote_port==sport &&
           IP_IS_V6(&p->local_ip) && IP_IS_V6(&p->remote_ip) &&
           !memcmp(ip+24,ip_2_ip6(&p->local_ip)->addr,16) &&
           !memcmp(ip+8,ip_2_ip6(&p->remote_ip)->addr,16)) {
#ifdef NET653
            if(pay) position653(p,tcp,pay);
#endif
            return 1;
        }
    return 0;
}

/* Count all direct and successfully walked IPv6 TCP segments exactly once.
 * "Post" means accept already happened BEFORE this frame; the handshake ACK
 * can itself carry bytes and cause both accept and receive in the same call. */
static void segment652(const u8_t *ip,const u8_t *tcp,unsigned n,int post) {
    unsigned other=D652_Short,head=0;
    if(n>=20) {
        head=(tcp[12]>>4)*4u;
        if(memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) other=D652_OtherAddr;
        else if((((unsigned)tcp[2]<<8)|tcp[3])!=7000) other=D652_OtherPort;
        else other=FIRST652_COUNT;
    }
    if(other!=FIRST652_COUNT) {
        ++d652[other];
        if(post) ++d652[D652_PostElse];
        if(head>=20 && head<n) ++d652[D652_OtherPay];
        d652[D652_LastOtherMs]=now652();
        return;
    }
    d652[D652_LastTargetMs]=now652();
    if(post) ++d652[D652_PostTarget];
    if(head<20 || head>n) { ++d652[D652_BadHeader]; return; }
    unsigned pay=n-head;
    int match=(post || pay) && matched652(ip,tcp,pay);
    if(post) {
        if(tcp[13]&2) ++d652[D652_PostSyn];
        if(!match) ++d652[D652_PostUnmatched];
        if(pay) ++d652[D652_PostPay];
    }
    if(tcp[13]&1) ++d652[D652_Fin];
    if(tcp[13]&4) ++d652[D652_Rst];
    if(!pay) { ++d652[D652_Empty]; return; }
    if(!d652[D652_PaySeg]++) {
        d652[D652_FirstPayMs]=now652();
        d652[D652_FirstPayLen]=pay;
    }
    d652[D652_PayBytes]+=pay;
    if(match) ++d652[D652_PayMatch];
}

static void receive652(unsigned n) {
    if(!n) return;
    if(!d652[D652_RecvCalls]++) {
        d652[D652_FirstRecvMs]=now652();
        d652[D652_FirstRecvLen]=n;
    }
    d652[D652_LastRecvMs]=now652();
    d652[D652_RecvBytes]+=n;
}
#endif
