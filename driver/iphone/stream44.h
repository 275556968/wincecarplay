// Bounded USBMUX v2 stream after the SYN handshake. No host or USB API here.
// One complete TCP payload may span USB reads. Do not confuse pure ACKs
// for intermediate writes with the final reply to the application message.
enum { PAYLOAD44=448, FRAME44=4096 };
typedef struct {
    U mux,ack,seq,next,confirmed,partials,have,need;
} Stream44;
static U pack44(Stream44 *c,B *buf,const B *data,U count,U flags) {
    if(count>PAYLOAD44) return 0;
    U size=36+count;
    put32link(buf,6); put32link(buf+4,size); put32link(buf+8,0xfeedface);
    put16link(buf+12,c->mux++); put16link(buf+14,c->ack);
    put16link(buf+16,1); put16link(buf+18,62078);
    put32link(buf+20,c->seq); put32link(buf+24,c->next);
    buf[28]=0x50; buf[29]=(B)flags;
    put16link(buf+30,512); put32link(buf+32,0);
    for(U j=0;j<count;j++) buf[36+j]=data[j];
    c->seq+=count;
    return size;
}
// Completed payload is frame[*offset .. *offset+*len). Consume it before
// feeding further bytes. Caller owns the scratch buffer and all I/O limits.
static U feed44(Stream44 *c,B *frame,B b,U *offset,U *len) {
    if(c->have>=FRAME44) return 4;
    frame[c->have++]=b;
    if(c->have==16) {
        U mark=be16word(frame+8);
        c->need=be16word(frame+4);
        if(c->need<16 || c->need>FRAME44 || (mark!=0xfaceface && mark!=0xfeedface)) return 4;
    }
    if(c->have!=c->need) return 0;
    U size=c->have;
    c->have=0; c->need=16;
    if(be16word(frame)==1) return 0;
    if(be16word(frame)!=6 || size<36 || get16link(frame+16)!=62078 ||
       get16link(frame+18)!=1) return 4;
    U at=16+4u*(frame[28]>>4),flags=frame[29],ack=be16word(frame+24);
    if(flags&4) return 10;
    if(at<36 || at>size || (flags!=16 && flags!=24) || be16word(frame+20)!=c->next ||
       ack-c->confirmed>c->seq-c->confirmed) return 4;
    if(ack!=c->seq) {
        if(at!=size) return 4;
        c->partials++;
    }
    c->ack=get16link(frame+12); c->confirmed=ack;
    if(at==size) return 0;
    *offset=at; *len=size-at; c->next+=*len;
    return 1;
}
