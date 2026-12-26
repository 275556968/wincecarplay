// Real-device build: exactly two read-only QueryType requests on one connection.
// Neither TLS nor pairing or private properties are requested from the phone.
#include "stream44.h"
enum { PADDED44=1100 };
static U send44(const LinkHost *a,U tx,B *b,LinkState *s,U *cleanup,Stream44 *c,
                U start,const B *payload,U length,U flags) {
    if(GetTickCount()-start>=3500) return 3;
    U n=pack44(c,b,payload,length,flags),sent=0;
    if(!n) return 4;
    U io=transfer17(a,tx,b,0,s,cleanup,n,&sent);
    if(io) { s->query.io=io; return io==9?9:io==11?3:2; }
    s->query.tx+=sent;
    if(length) s->segments++;
    return 0;
}
static U query18(const LinkHost *a,U tx,U rx,B *b,LinkState *s,U *cleanup,U ack,U next) {
    Stream44 c={3,ack,1,next,1,0,0,16};
    Query18 *q=&s->query;
    U start=GetTickCount(),result=7,rc;
    B *frame=b+1024,*body=frame+FRAME44;
    _Static_assert(sizeof(xml18)+3<=PAYLOAD44 && PADDED44+4<=FRAME44,"query scratch");
    for(U round=0;round<2;round++) {
        U size=round?PADDED44:sizeof(xml18)-1;
        put32link(body,size);
        // Whitespace before </dict> does not alter the two dictionary fields.
        U pos=4;
        for(U i=0;i<sizeof(xml18)-1;i++) {
            if(round && i==sizeof(xml18)-1-15)
                while(pos<4+size-15) body[pos++]=' ';
            body[pos++]=(B)xml18[i];
        }
        q->body=0; q->stage=1; result=7;
        for(U off=0;off<pos;) {
            U n=pos-off>PAYLOAD44?PAYLOAD44:pos-off;
            rc=send44(a,tx,b,s,cleanup,&c,start,body+off,n,16);
            if(rc) return rc;
            off+=n;
        }
        U used=0,total=0;
        for(U read=0;read<12;read++) {
            q->stage=2;
            if(GetTickCount()-start>=3500) { result=3; goto close; }
            U count=0,io=transfer17(a,rx,b+512,1,s,cleanup,0,&count);
            q->reads++;
            if(io) {
                q->io=io;
                if(io!=15 || *cleanup) return io==9?9:io==15?3:2;
                result=3; goto close;
            }
            q->rx+=count;
            U progress=0;
            for(U j=0;j<count;j++) {
                U at=0,len=0;
                U status=feed44(&c,frame,b[512+j],&at,&len);
                s->partialAcks=c.partials;
                if(!status) continue;
                if(status==10) return 10;
                if(status!=1 || len>1024-used) { result=4; goto close; }
                for(U k=0;k<len;k++) body[used++]=frame[at+k];
                progress+=len;
                if(used>=4) {
                    U bytes=be16word(body);
                    if(!bytes || bytes>1020 || used>bytes+4) { result=4; goto close; }
                    total=bytes+4; q->body=bytes;
                }
            }
            if(progress) {
                q->stage=3;
                rc=send44(a,tx,b,s,cleanup,&c,start,0,0,16);
                if(rc) return rc;
            }
            if(total && used==total && !c.have) {
                result=classify18(body+4,total-4);
                if(result==1) {
                    if(!round) s->firstBody=q->body;
                    s->replies++;
                }
                break;
            }
        }
        if(result!=1) break;
    }
close:
    q->stage=4;
    rc=send44(a,tx,b,s,cleanup,&c,start,0,0,4);
    if(!rc) q->closed=1;
    return rc?rc:result;
}
