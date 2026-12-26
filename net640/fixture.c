/* Standalone ARM test image, never linked into the USB driver. Only the
 * Ethernet stack and pure text formatter are under test. No phone APIs. */
#ifndef OFFLINE640
#error RAM fixture only
#endif
#include "../net633/port.c"
#include "timeline.h"
typedef u8_t B;
#include "formatter640.inc"

static Timing640 trace;
static unsigned boot_if;

/* Record the interface actually accepted by the existing boot() function. */
int boot640(unsigned id, const B *hw) {
    int rc = boot(id, hw);
    if (!rc) boot_if=id;
    return rc;
}

/* Test the declaration separately from the actual NIC and listening PCB.
 * The port argument is a negative-test override; zero uses the source bytes. */
unsigned begin640(unsigned now, unsigned budget, const B *advertised,
                  unsigned test_port, unsigned data_if) {
    unsigned ok=0;
    if (state==1 && listener && netif_added) {
        B text[48];
        ip6_addr_t declared;
        const ip6_addr_t *actual=netif_ip6_addr(&iface,0);
        unsigned n=post637_ipv6str(text,advertised);
        unsigned port=test_port ? test_port : PORT640;
        if (n>1 && n<=sizeof(text) && !text[n-1] && ip6addr_aton((const char *)text,&declared)
            && ip6_addr_cmp_zoneless(&declared,actual)) ok|=READY_ADDR;
        if (listener->local_port==port) ok|=READY_PORT;
        if (boot_if==data_if && netif_is_up(&iface) && netif_is_link_up(&iface)) ok|=READY_IF;
        if (listener->state==LISTEN && IP_IS_V6(&listener->local_ip)
            && (ip_addr_isany(&listener->local_ip) ||
                ip6_addr_cmp_zoneless(ip_2_ip6(&listener->local_ip),actual))
            && ip6_addr_ispreferred(netif_ip6_addr_state(&iface,0))) ok|=READY_LISTEN;
    }
    reset640(&trace, now, budget, ok);
    return ok;
}

/* Sample at return from an actual pump. "IN armed" requires a submitted
 * read, not just an open pipe; "OUT full" requires successful completion. */
int pump640(const Host633 *f,U in,U out,U now,U stop) {
    int rc=pump633(f,in,out,now,stop);
    if (!stop) sample_pump640(&trace,now,rc);
    if (pending && !writing && !stopping) mark640(&trace,T_IN_ARMED,now);
    if (frIPv6) mark640(&trace,T_IPV6,now);
    if (full) mark640(&trace,T_OUT_FULL,now);
    if (nsFull) mark640(&trace,T_NS_FULL,now);
    if (naMatch) mark640(&trace,T_NA_TARGET,now);
    if (syn7000) mark640(&trace,T_SYN,now);
    if (saFull) mark640(&trace,T_SYNACK,now);
    if (accepted) mark640(&trace,T_ACCEPT,now);
    if (received) mark640(&trace,T_DATA,now);
    if (closed) mark640(&trace,T_FIN,now);
    if (rc<0) mark640(&trace,T_ERROR,now);
    if (rc==2 || stop) mark640(&trace,T_STOP,now);
    gate640(&trace,now,0);
    return rc;
}

void peer640(unsigned now) {
    if (state==1 && frIPv6 && full) gate640(&trace,now,1);
}
int read640(unsigned now,unsigned status,unsigned kind,unsigned length) {
    return control640(&trace,now,status,kind,length);
}
unsigned copy640(void *target,unsigned capacity) {
    if (capacity>=sizeof(trace)) memcpy(target,&trace,sizeof(trace));
    return sizeof(trace);
}
