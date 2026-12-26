// Only fixed, unpaired requests. Raw payloads stay in the USB buffer.
static int token18(const B **at,const B *end,const char *str) {
    const B *p=*at;
    while(p<end && (*p==32 || *p==9 || *p==10 || *p==13)) p++;
    while(*str) if(p==end || *p++!=(B)*str++) return 0;
    *at=p; return 1;
}
#ifdef PUBLIC40
enum { FRAME18=4096, READS18=16 };
#include "public40.h"
#else
enum { FRAME18=1024, READS18=6 };
static U classify18(const B *p,U n) {
    const B *end=p+n;
    if(token18(&p,end,"bplist00")) return 8; // unsupported, not confirmation
    if(token18(&p,end,"<?xml ")) {
        while(p<end && *p!='?') p++;
        if(!token18(&p,end,"?>")) return 4;
    }
    if(token18(&p,end,"<!DOCTYPE plist ")) {
        while(p<end && *p!='>' && *p!='<' && *p!='[') p++;
        if(!token18(&p,end,">")) return 4;
    }
    if(!token18(&p,end,"<plist version=\"1.0\">") || !token18(&p,end,"<dict>")) return 4;
    U fields=0;
    for(U j=0;j<2;j++) {
        if(token18(&p,end,"<key>Error</key>")) return 6;
        if(token18(&p,end,"<key>Request</key>")) {
            if(fields&1 || !token18(&p,end,"<string>QueryType</string>")) return 4;
            fields|=1;
        } else if(token18(&p,end,"<key>Type</key>")) {
            if(fields&2 || !token18(&p,end,"<string>com.apple.mobile.lockdown</string>")) return 5;
            fields|=2;
        } else return 4;
    }
    if(!token18(&p,end,"</dict>") || !token18(&p,end,"</plist>") ||
       !token18(&p,end,"") || p!=end) return 4;
    return fields==3?1:4;
}
static const char xml18[]=
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\"><dict><key>Label</key><string>CEProbe</string>"
    "<key>Request</key><string>QueryType</string></dict></plist>";
#endif
#ifdef FLOW44
#include "query44.h"
#else
typedef struct { U mux,ack,seq,next,start; } Stream18;
static U transmit18(const LinkHost *a,U tx,B *b,LinkState *s,U *cleanup,Stream18 *c,U flags,int request) {
    Query18 *q=&s->query;
    U count=0,n=36;
    if(GetTickCount()-c->start>=3500) return 3;
    if(request) {
        put32link(b+36,sizeof(xml18)-1);
        for(U i=0;i<sizeof(xml18)-1;i++) b[40+i]=xml18[i];
        n=40+sizeof(xml18)-1;
    }
    _Static_assert(sizeof(xml18)+40<512,"one TX buffer");
    put32link(b,6); put32link(b+4,n); put32link(b+8,0xfeedface);
    put16link(b+12,c->mux++); put16link(b+14,c->ack);
    put16link(b+16,1); put16link(b+18,62078);
    put32link(b+20,c->seq); put32link(b+24,c->next);
    b[28]=0x50; b[29]=flags;
    put16link(b+30,512); put32link(b+32,0);
    U io=transfer17(a,tx,b,0,s,cleanup,n,&count);
    if(io) { q->io=io; return io==9?9:io==11?3:2; }
    c->seq+=n-36;
    q->tx+=count;
    return 0;
}
static U query18(const LinkHost *a,U tx,U rx,B *b,LinkState *s,U *cleanup,U ack,U next) {
    Query18 *q=&s->query;
    Stream18 c={3,ack,1,next,GetTickCount()};
    q->stage=1;
    U rc=transmit18(a,tx,b,s,cleanup,&c,16,1);
    if(rc) return rc;
    // Layout is TX 512, RX 512, one mux frame and one plist, each FRAME18.
    B *frame=b+1024,*body=frame+FRAME18;
    U have=0,need=16,used=0,total=0,received=0;
    U result=7;
    for(U read=0;read<READS18;read++) {
        q->stage=2;
        if(GetTickCount()-c.start>=3500) { result=3; break; }
        U count=0,io=transfer17(a,rx,b+512,1,s,cleanup,0,&count);
        q->reads=read+1;
        if(io) {
            q->io=io;
            if(io!=15 || *cleanup) return io==9?9:io==15?3:2;
            result=3; break;
        }
        received+=count; q->rx=received;
        U progress=0;
        for(U j=0;j<count;j++) {
            frame[have++]=b[512+j];
            if(have==16) {
                need=be16word(frame+4);
                U mark=be16word(frame+8);
                if(need<16 || need>FRAME18 || (mark!=0xfaceface && mark!=0xfeedface)) {
                    result=4; goto close;
                }
            }
            if(have!=need) continue;
            U size=have;
            have=0; need=16;
            if(be16word(frame)==1) continue;
            if(be16word(frame)!=6 || size<36 || get16link(frame+16)!=62078 ||
               get16link(frame+18)!=1) { result=4; goto close; }
            U offset=16+4u*(frame[28]>>4),flags=frame[29];
            if(flags&4) return 10;
            if(offset<36 || offset>size || (flags!=16 && flags!=24) ||
               be16word(frame+20)!=c.next || be16word(frame+24)!=c.seq ||
               size-offset>FRAME18-used) { result=4; goto close; }
            c.ack=get16link(frame+12);
            for(U k=offset;k<size;k++) body[used++]=frame[k];
            progress+=size-offset;
            c.next+=size-offset;
            if(used>=4) {
                U len=be16word(body);
                if(!len || len>FRAME18-4 || used>len+4) { result=4; goto close; }
                total=len+4; q->body=len;
            }
        }
        if(progress) {
            q->stage=3;
            rc=transmit18(a,tx,b,s,cleanup,&c,16,0);
            if(rc) return rc;
        }
        if(total && used==total && !have) {
#ifdef PUBLIC40
            result=classify40(body+4,total-4,s);
#else
            result=classify18(body+4,total-4);
#endif
            break;
        }
    }
close:
    q->stage=4;
    rc=transmit18(a,tx,b,s,cleanup,&c,4,0);
    if(!rc) q->closed=1;
    return rc?rc:result;
}
#endif
