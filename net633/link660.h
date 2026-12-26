/* Included in port.c only. Timestamps are pump samples since the first
 * pump (same origin as 6.52), not packet timestamps. No packet retention. */
#include "link660_fields.h"
#if !defined(NET652) || !defined(NET650) || !defined(NET647)
#error 6.60 needs the pump clock, standard neighbor seeding and IPv4 statistics
#endif
#ifdef NET658
_Static_assert(POSTM4_658_BASE+POSTM4_658_COUNT<=LINK660_BASE,"link stats overlap");
#endif
static unsigned link660[LINK660_COUNT];
static unsigned dad660, us660, naQ660;

static void reset660(void) {
    memset(link660,0,sizeof(link660));
    dad660=us660=naQ660=0;
    link660[L660_Mode]=1;
}

/* Called on a structurally bounded IPv6 datagram after the extension walk.
 * Count frames BEFORE the first target SYN, not including the SYN itself.
 * Neither the NS destination nor a port-level ACK proves TCP acceptance. */
static void input660(const u8_t *ip,unsigned nh,const u8_t *p,unsigned len) {
    unsigned kind=9, now=now652(), syn=0;
    if(nh==58 && len>=8) {
        kind=6;
        if(p[0]==135) {
            unsigned nz=0;
            for(unsigned i=0;i<16;i++) nz|=ip[8+i];
            if(!nz) {
                kind=1;
                if(!dad660++) link660[L660_DadMs]=now;
            } else if(len>=24 && !memcmp(p+8,netif_ip6_addr(&iface,0)->addr,16)) {
                kind=2;
                if(!us660++) link660[L660_UsMs]=now;
                if(!syn7000) link660[L660_PreSynUs]++;
            } else kind=3;
        } else if(p[0]==136) kind=4;
        else if(p[0]==133) kind=5;
    } else if(nh==17 && len>=8) {
        kind=7;
    } else if(nh==6 && len>=20) {
        kind=8;
        unsigned th=(p[12]>>4)*4u;
        if(th>=20 && th<=len && (((unsigned)p[2]<<8)|p[3])==7000 &&
           !memcmp(ip+24,netif_ip6_addr(&iface,0)->addr,16)) {
            syn=(p[13]&0x17)==2;
            if(syn7000 && !link660[L660_AckSeen] && (p[13]&0x16)==0x10) {
                link660[L660_AckSeen]=1;
                link660[L660_AckMs]=now;
                link660[L660_AckData]=len>th;
                link660[L660_SaAtAck]=saFull;
                link660[L660_SynAtAck]=syn7000;
            }
        }
    }
    if(!link660[L660_First6]) {
        link660[L660_First6]=kind;
        link660[L660_First6Ms]=now;
    }
    if(!syn7000 && !syn) link660[L660_PreSyn6]++;
}

/* TX enqueue and completed USB writes are separate observations. */
static void queued660(const u8_t *e,unsigned size) {
    if(size<62 || e[12]!=0x86 || e[13]!=0xdd) return;
    const u8_t *ip=e+14;
    if(ip[6]==58 && ip[40]==136 && !naQ660++) link660[L660_NaQMs]=now652();
    if(ip[6]==6 && size>=74 && (ip[53]&0x17)==0x12 && !link660[L660_SaQ]++)
        link660[L660_SaQMs]=now652();
}
static void written660(const u8_t *ip,unsigned size) {
    /* Already checked IPv6, Ethernet size and transfer count; totals include this write. */
    if(ip[6]==58 && size>=62 && ip[40]==136) {
        if(naFull==1) link660[L660_NaFullMs]=now652();
        if(!syn7000) link660[L660_PreSynNa]++;
    }
    if(ip[6]==6 && size>=74 && (ip[53]&0x17)==0x12) {
        if(saFull==2) link660[L660_Sa2Ms]=now652();
        link660[L660_SaLastMs]=now652();
    }
}
