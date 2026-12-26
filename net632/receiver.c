/* Offline fixture only. No USB, pairing or OS entry points. */
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/ethip6.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include <string.h>

static struct netif iface;
static u32_t clock_ms;
u32_t sys_now(void){return clock_ms;}
void tick(void){clock_ms+=250;sys_check_timeouts();}
unsigned accepted,received,closed,failed;
unsigned char rx[2048],tx[8][2048],first[64];
unsigned ntx;
static unsigned le(const u8_t *p){return p[0]+256u*p[1];}
static void put(u8_t *p,unsigned x){p[0]=x;p[1]=x>>8;}
static err_t emit(struct netif *n,struct pbuf *p){
    unsigned size=p->tot_len;
    if(ntx>=8 || size>2020)return ERR_BUF;
    u8_t *b=tx[ntx++];
    memset(b,0,28);
    memcpy(b,"NCMH",4);put(b+4,12);put(b+6,ntx-1);put(b+8,28+size);put(b+10,12);
    memcpy(b+12,"NCM0",4);put(b+16,16);put(b+20,28);put(b+22,size);
    return pbuf_copy_partial(p,b+28,size,0)==size?ERR_OK:ERR_BUF;
}
/* One NDP16, one Ethernet datagram per synthetic block. */
int feed(unsigned id,unsigned size){
    if(id!=5 || size<28 || size>sizeof rx || memcmp(rx,"NCMH",4) ||
       le(rx+4)!=12 || le(rx+8)!=size || le(rx+10)!=12 ||
       memcmp(rx+12,"NCM0",4) || le(rx+16)!=16 || le(rx+18) ||
       le(rx+24) || le(rx+26))return -1;
    unsigned at=le(rx+20),len=le(rx+22);
    if(at<28 || len<54 || at+len>size)return -2;
    struct pbuf *p=pbuf_alloc(PBUF_RAW,len,PBUF_POOL);
    if(!p)return -3;
    if(pbuf_take(p,rx+at,len)!=ERR_OK || iface.input(p,&iface)!=ERR_OK){
        pbuf_free(p);return -4;
    }
    return 0;
}
static err_t start(struct netif *n){
    n->name[0]='n';n->name[1]='c';n->mtu=1500;
    n->flags=NETIF_FLAG_MLD6|NETIF_FLAG_ETHERNET|NETIF_FLAG_BROADCAST;
    n->hwaddr_len=6;n->hwaddr[0]=2;n->hwaddr[5]=2;
    n->output_ip6=ethip6_output;n->linkoutput=emit;
    return ERR_OK;
}
static void lost(void *arg,err_t err){failed++;}
static err_t receive(void *arg,struct tcp_pcb *p,struct pbuf *data,err_t err){
    if(!data){
        if(tcp_close(p)!=ERR_OK){failed++;tcp_abort(p);return ERR_ABRT;}
        closed++;return ERR_OK;
    }
    if(!received)pbuf_copy_partial(data,first,LWIP_MIN(data->tot_len,sizeof first),0);
    received+=data->tot_len;
    tcp_recved(p,data->tot_len);pbuf_free(data);return ERR_OK;
}
static err_t accept_one(void *arg,struct tcp_pcb *p,err_t err){
    if(!p || err!=ERR_OK)return ERR_VAL;
    accepted++;tcp_recv(p,receive);tcp_err(p,lost);return ERR_OK;
}
int boot(void){
    lwip_init();
    if(!netif_add_noaddr(&iface,0,start,ethernet_input))return 1;
    netif_create_ip6_linklocal_address(&iface,1);
    netif_ip6_addr_set_state(&iface,0,IP6_ADDR_PREFERRED);
    netif_set_default(&iface);netif_set_link_up(&iface);netif_set_up(&iface);
    struct tcp_pcb *p=tcp_new_ip_type(IPADDR_TYPE_V6);
    if(!p || tcp_bind(p,IP6_ADDR_ANY,7000)!=ERR_OK)return 2;
    p=tcp_listen(p);if(!p)return 3;tcp_accept(p,accept_one);return 0;
}
