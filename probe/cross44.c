// PC emulation only. Peer44 is supplied by test_cross44.py, not WinCE.
#define entry original43
#include "btls43.c"
#undef entry
#include "../driver/iphone/words44.h"
static U be16word(const B *p) { return (get16link(p)<<16)|get16link(p+2); }
#include "../driver/iphone/stream44.h"
extern U Peer44(U write,B *data,U size);
static B rx[512],tx[512],frame[FRAME44];
int entry(void) {
    Stream44 c={3,11,1,0xffffff00u,1,0,0,16};
    br_ssl_client_zero(&state.c);
    for(U i=0;i<32;i++) state.seed[i]=(B)(i+3);
    config(client,&state.xc,0);
    br_ssl_client_set_single_rsa(&state.c,&cchain,1,&clientKey,br_rsa_i31_pkcs1_sign);
    if(!br_ssl_client_reset(&state.c,"server.invalid",0)) return 2;
    U written=0,read=0,closing=0;
    for(U turn=0;turn<1024;turn++) {
        size_t n=0;
        U st=br_ssl_engine_current_state(client);
        if(st&BR_SSL_CLOSED) {
            if(br_ssl_engine_last_error(client)) return 1000+br_ssl_engine_last_error(client);
            return closing && c.partials && !c.have?0:3;
        }
        if(st&BR_SSL_SENDREC) {
            B *p=br_ssl_engine_sendrec_buf(client,&n);
            U count=minU(n,PAYLOAD44);
            U total=pack44(&c,tx,p,count,16);
            if(!total || Peer44(1,tx,total)!=total) return 4;
            br_ssl_engine_sendrec_ack(client,count);
            continue;
        }
        if(st&BR_SSL_RECVAPP) {
            B *p=br_ssl_engine_recvapp_buf(client,&n);
            if(n>4096-read) return 5;
            for(U j=0;j<n;j++) if(p[j]!=expected(4092,read+j)) return 6;
            read+=n;
            br_ssl_engine_recvapp_ack(client,n);
            if(read==4096) { closing=1; br_ssl_engine_close(client); }
            continue;
        }
        if((st&BR_SSL_SENDAPP) && !written) {
            if(!ready(client)) return 7;
            B *p=br_ssl_engine_sendapp_buf(client,&n);
            if(n<918) return 8;
            for(U j=0;j<918;j++) p[j]=expected(914,j);
            br_ssl_engine_sendapp_ack(client,918);
            br_ssl_engine_flush(client,0);
            written=1;
            continue;
        }
        if(!(st&BR_SSL_RECVREC)) return 9;
        U got=Peer44(0,rx,sizeof(rx));
        if(!got || got>sizeof(rx)) return 10;
        for(U j=0;j<got;j++) {
            U pos=0,len=0;
            U res=feed44(&c,frame,rx[j],&pos,&len);
            if(!res) continue;
            if(res!=1) return 11;
            while(len) {
                B *to=br_ssl_engine_recvrec_buf(client,&n);
                U amount=minU(n,len);
                if(!to || !amount) return 12;
                memcpy(to,frame+pos,amount);
                br_ssl_engine_recvrec_ack(client,amount);
                pos+=amount; len-=amount;
            }
            U total=pack44(&c,tx,0,0,16);
            if(Peer44(1,tx,total)!=total) return 13;
        }
    }
    return 14;
}
