// CEProbe 4.6: Real-iPhone standard Lockdown Pair + StartSession + BearSSL TLS 1.2 +
// encrypted QueryType + StopSession over Config 5 USBMUX 2.0. Ephemeral keys/IDs stay
// inside LocalAlloc work memory and are wiped unconditionally before exit.
#pragma once
#include "bearssl.h"
#include "../../probe/freestanding43.h"
#include "../../probe/x509_lockdown46.h"
#include "mfi55.h"

enum {
    P46_PAYLOAD=448,
    P46_FRAME_MAX=8192,
    P46_TCP_MAX=8192,
    P46_BODY_MAX=6656,
    P46_STEP_MS=5000,
    P46_TLS_MS=8000,
    P46_PAIR_MS=60000,
    P46_CLOSE_MS=1500
};

typedef struct {
    const LinkHost *a;
    U tx,rx;
    B *b;
    LinkState *s;
    U *cleanup;
    U mux,ack,sport,seq,next,confirmed;
    U setupDone,tcpOpen,finSeen,rstSeen;
#ifdef KTLS48
    U remote,latePort,lockSeq,lockNext;
#endif
    U rxPos,rxLen,have,need,tcpOff,tcpLen,progressBytes;
    B *frame,*tcpIn,*rxBuf;
#ifdef NEXT673
    U persistIn,inPending;
#endif
} Mux46;

typedef struct {
    Mux46 mux;
    br_ssl_client_context c;
    br_x509_minimal_context xc;
    br_rsa_private_key rootSk;
    br_rsa_public_key rootPk,devPk;
    br_x509_trust_anchor rootTa;
    br_x509_certificate rootChain;
    U rootDerLen,hostDerLen,devDerLen;
    B rootPriv[640],rootPub[260];
    B rootDn[2];
    B devPubDer[512];
    B rootDer[1024],hostDer[1024],devDer[1024];
    B pem[1600];
    B tbs[1280];
    B ioBuf[BR_SSL_BUFSIZE_BIDI];
    B frame[P46_FRAME_MAX];
    B tcpIn[P46_TCP_MAX];
    B rxBuf[512];
    B body[P46_BODY_MAX];
    B hostId[40],systemBuid[40],sessionId[68],seed[64];
#ifdef NEXT684
    U pair684Cached,devPubFmt684,devPubDerLen684,devDerLen684;
#endif
#ifdef NEXT692
    U phoneCount692;
    B freshHostId692[40],freshBuid692[40];
    struct {
        U devPubFmt,devPubDerLen,devDerLen;
        B hostId[40],systemBuid[40];
        B devPubDer[512];
    } phones692[PAIR692_MAX_PHONES];
#endif
#ifdef MFI55
    volatile U authReady,authErr,authCertLen;
    B authCert[AUTH55_CERT_MAX],authKey[32];
#ifdef NEXT670
    volatile U authP7bLen;
    B authP7b[AUTH55_CERT_MAX];
#endif
    U authPendLen;
    B authPend[2048];
    B authPeer,authTxSeq,authRxSeq;
    U authMsgLen,authLinkLen,authLinkNeed;
    B authMsg[AUTH55_MSG_MAX],authLink[AUTH55_LINK_MAX];
#endif
} Pair46Work;

static U sleep_poll46(LinkState *s,U totalMs) {
    for(U done=0;done<totalMs;done+=50) {
        if(stopped16(s)) return 9;
        Sleep(totalMs-done<50?totalMs-done:50);
    }
    return stopped16(s)?9:0;
}

static U mux46_send_pkt(Mux46 *m,U proto,U flags,const B *data,U len) {
    if(len>P46_PAYLOAD || 36u+len>512u) return 4;
    if(stopped16(m->s)) return 9;
    U hdr=(proto==2)?17u:36u;
    U size=(proto==2)?17u:(36u+len);
    for(U i=0;i<hdr;i++) m->b[i]=0;
    put32link(m->b,proto);
    put32link(m->b+4,size);
    put32link(m->b+8,0xfeedfaceu);
    put16link(m->b+12,m->mux++);
    put16link(m->b+14,m->ack);
    if(proto==2) {
        m->b[16]=7;
    } else {
        put16link(m->b+16,m->sport);
#ifdef KTLS48
        put16link(m->b+18,m->remote?m->remote:62078);
#else
        put16link(m->b+18,62078);
#endif
        put32link(m->b+20,m->seq);
        put32link(m->b+24,m->next);
        m->b[28]=0x50;
        m->b[29]=(B)flags;
        put16link(m->b+30,512);
        for(U i=0;i<len;i++) m->b[36+i]=data[i];
        m->seq+=len;
    }
    U sent=0,io=transfer17(m->a,m->tx,m->b,0,m->s,m->cleanup,size,&sent);
    if(io) {
        m->s->query.io=io;
        if(!m->s->link.io) m->s->link.io=io;
        return io==9?9:io==11?3:2;
    }
    m->s->pair.txTotal+=sent;
    return 0;
}

static U mux46_drain_rx(Mux46 *m) {
    while(m->rxPos<m->rxLen) {
        B byte=m->rxBuf[m->rxPos++];
        if(m->have>=P46_FRAME_MAX) return 4;
        m->frame[m->have++]=byte;
        if(m->have==16) {
            U mark=be16word(m->frame+8);
            m->need=be16word(m->frame+4);
            if(m->need<16 || m->need>P46_FRAME_MAX ||
               (mark!=0xfacefaceu && mark!=0xfeedfaceu)) return 4;
        }
        if(m->have!=m->need) continue;
        U size=m->have;
        m->have=0; m->need=16;
        U mtype=be16word(m->frame);
        if(mtype==1) {
            m->s->link.control++;
            continue;
        }
        if(mtype!=6 || size<36) return 4;
        U sport=get16link(m->frame+16),dport=get16link(m->frame+18);
#ifdef KTLS48
        // The physical stream and MUX counters are shared. While Lockdown is
        // idle, only an empty ACK can legitimately advance its paused flow.
        if(m->remote && sport==62078 && dport+1==m->sport) {
            if(m->frame[29]!=16 || 16u+4u*(m->frame[28]>>4)!=size ||
               be16word(m->frame+20)!=m->lockNext ||
               be16word(m->frame+24)!=m->lockSeq) return 4;
            m->s->svcDeferred++;
            m->ack=get16link(m->frame+12);
            continue;
        }
        // A late FIN/ACK or RST on the retired CarKit tuple is not Lockdown data.
        if(!m->remote && m->latePort && sport==m->latePort && dport==m->sport+1) {
            m->ack=get16link(m->frame+12);
            continue;
        }
        if(m->remote) {
            if(sport!=m->remote || dport!=m->sport) return 4;
        } else
#endif
        if(sport!=62078 || !dport || dport>m->sport) return 4;
        if(dport<m->sport) {
            m->ack=get16link(m->frame+12);
            continue;
        }
        U at=16u+4u*(m->frame[28]>>4),flags=m->frame[29];
        U pseq=be16word(m->frame+20),pack=be16word(m->frame+24);
        if(at<36 || at>size) return 4;
        if(!m->tcpOpen) {
            if(flags&4) return 3;
            if(flags!=0x12 || pack!=1 || at!=size) return 4;
            m->ack=get16link(m->frame+12);
            m->next=pseq+1;
            m->seq=1;
            m->confirmed=1;
            m->tcpOpen=1;
            m->s->link.flags=flags;
            return 1;
        }
        m->ack=get16link(m->frame+12);
        if(flags&4) { m->rstSeen=1; return 10; }
        if((flags&~0x19u)!=0 || !(flags&0x11u)) return 4;
        if(pack-m->confirmed>m->seq-m->confirmed) return 4;
        if(pack!=m->seq) m->s->pair.partialAcks++;
        m->confirmed=pack;
        U dlen=size-at;
        if(dlen || (flags&1)) {
            if(pseq!=m->next) return 4;
            if(dlen) {
                if(m->tcpOff) {
                    memmove(m->tcpIn,m->tcpIn+m->tcpOff,m->tcpLen);
                    m->tcpOff=0;
                }
                if(dlen>P46_TCP_MAX-m->tcpLen) return 4;
                memcpy(m->tcpIn+m->tcpLen,m->frame+at,dlen);
                m->tcpLen+=dlen;
                m->next+=dlen;
                m->progressBytes+=dlen;
            }
            if(flags&1) {
                m->finSeen=1;
                m->next+=1;
                m->progressBytes+=1;
            }
        }
    }
    return 0;
}

static U mux46_setup(Mux46 *m) {
    if(m->setupDone) return 0;
    m->mux=0; m->ack=0xffffu;
    m->need=16;
    U rc=mux46_send_pkt(m,2,0,0,0);
    if(rc) return rc;
    m->setupDone=1;
    m->s->link.tx+=17;
    return 0;
}

#ifdef NEXT673
static void mux673_stop_in(Mux46 *m) {
    if(!m) return;
    m->persistIn=0;
    if(m->inPending) {
        if(!m->a->complete(m->inPending) && !m->a->abort(m->inPending,0)) *m->cleanup|=1;
        for(U i=0;!m->a->complete(m->inPending) && i<40;i++) Sleep(5);
        if(!m->a->release(m->inPending)) *m->cleanup|=2;
        m->inPending=0;
    }
}
#endif

static U mux46_step_in(Mux46 *m,U startMs,U limitMs) {
    if(m->rxPos<m->rxLen) {
        U d=mux46_drain_rx(m);
        if(m->progressBytes && m->tcpOpen && !m->rstSeen) {
            U ackRc=mux46_send_pkt(m,6,16,0,0);
            m->progressBytes=0;
            if(ackRc) return ackRc;
        }
        if(d) return d;
        if(m->tcpOpen && (m->tcpLen || m->finSeen || m->rstSeen)) return 0;
    }
    while(m->rxPos>=m->rxLen) {
        if(stopped16(m->s)) return 9;
#ifdef NEXT673
        if(m->persistIn) {
            if(!m->inPending) {
                if(*m->cleanup) return 2;
                m->inPending=m->a->bulk(m->rx,0,0,0x380,512,m->b+512,0);
                if(!m->inPending) return 2;
            }
            if(!m->a->complete(m->inPending)) {
                if(limitMs<=1 || GetTickCount()-startMs>=limitMs) return 3;
                Sleep(5);
                continue;
            }
            U count=0,err=0;
            U ok=m->a->status(m->inPending,&count,&err);
            if(!m->a->release(m->inPending)) *m->cleanup|=2;
            m->inPending=0;
            m->s->pair.muxReads++;
            if(!ok || err) return 2;
            if(!count || count>512) return 4;
            memcpy(m->rxBuf,m->b+512,count);
            m->rxPos=0; m->rxLen=count;
            m->s->pair.rxTotal+=count;
            if(m->sport==1) m->s->link.rx+=count;
            U d=mux46_drain_rx(m);
            if(m->progressBytes && m->tcpOpen && !m->rstSeen) {
                U ackRc=mux46_send_pkt(m,6,16,0,0);
                m->progressBytes=0;
                if(ackRc) return ackRc;
            }
            return d;
        }
#endif
        if(GetTickCount()-startMs>=limitMs) return 3;
        U count=0,io=transfer17(m->a,m->rx,m->b+512,1,m->s,m->cleanup,0,&count);
        m->s->pair.muxReads++;
        if(io==15) {
            if(*m->cleanup) return 2;
            continue;
        }
        if(io) {
            m->s->query.io=io;
            if(!m->s->link.io) m->s->link.io=io;
            return io==9?9:2;
        }
        if(!count || count>512) return 4;
        memcpy(m->rxBuf,m->b+512,count);
        m->rxPos=0; m->rxLen=count;
        m->s->pair.rxTotal+=count;
        if(m->sport==1) m->s->link.rx+=count;
        U d=mux46_drain_rx(m);
        if(m->progressBytes && m->tcpOpen && !m->rstSeen) {
            U ackRc=mux46_send_pkt(m,6,16,0,0);
            m->progressBytes=0;
            if(ackRc) return ackRc;
        }
        return d;
    }
    return 0;
}

static U mux46_connect(Mux46 *m,U limitMs) {
    U rc=mux46_setup(m);
    if(rc) return rc;
    m->sport++;
    m->seq=0; m->next=0; m->confirmed=0;
    m->tcpOpen=0; m->finSeen=0; m->rstSeen=0;
    m->tcpOff=0; m->tcpLen=0; m->progressBytes=0;
#ifdef KTLS48
    if(!m->remote)
#endif
    { m->have=0; m->need=16; }
    m->s->pair.muxConnCount++;
    rc=mux46_send_pkt(m,6,2,0,0);
    if(rc) return rc;
    U start=GetTickCount();
    while(!m->tcpOpen) {
        U stepRc=mux46_step_in(m,start,limitMs);
        if(stepRc==1) break;
        if(stepRc) return stepRc;
    }
    rc=mux46_send_pkt(m,6,16,0,0);
    if(rc) return rc;
    if(m->sport==1) {
        m->s->link.result=1;
        m->s->link.stage=5;
        m->s->link.reads=m->s->pair.muxReads;
        m->s->link.tx=m->s->pair.txTotal;
    }
    return 0;
}

static U mux46_close(Mux46 *m) {
    U rc=0;
    if(m->tcpOpen) {
        if(!stopped16(m->s) && !*m->cleanup) rc=mux46_send_pkt(m,6,4,0,0);
        else rc=9;
        m->tcpOpen=0;
    }
    m->rxPos=0; m->rxLen=0;
    m->tcpOff=0; m->tcpLen=0;
    m->have=0; m->need=16;
    m->progressBytes=0;
    m->finSeen=0; m->rstSeen=0;
    return rc;
}

static U mux46_send_all(Mux46 *m,const B *data,U len) {
    U off=0;
    while(off<len) {
        U chunk=len-off>P46_PAYLOAD?P46_PAYLOAD:len-off;
        U rc=mux46_send_pkt(m,6,16,data+off,chunk);
        if(rc) return rc;
        off+=chunk;
    }
    return 0;
}

static U mux46_read_exact(Mux46 *m,B *out,U need,U limitMs) {
    U start=GetTickCount(),got=0;
    while(got<need) {
        if(m->tcpLen) {
            U take=m->tcpLen>need-got?need-got:m->tcpLen;
            memcpy(out+got,m->tcpIn+m->tcpOff,take);
            m->tcpOff+=take; m->tcpLen-=take; got+=take;
            if(!m->tcpLen) m->tcpOff=0;
            continue;
        }
        if(m->finSeen || m->rstSeen) return 3;
        U stepRc=mux46_step_in(m,start,limitMs);
        if(stepRc==10) return 3;
        if(stepRc) return stepRc;
    }
    return 0;
}

// ---------- Minimal XML plist builders and strict response scanner ----------
static int xml_append(B *buf,U cap,U *pos,const char *s) {
    while(*s) {
        if(*pos>=cap) return 0;
        buf[(*pos)++]=(B)*s++;
    }
    return 1;
}

static int xml_start_plist(B *buf,U cap,U *pos) {
    return xml_append(buf,cap,pos,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>");
}

static int xml_kv_str(B *buf,U cap,U *pos,const char *k,const char *v) {
    return xml_append(buf,cap,pos,"<key>") && xml_append(buf,cap,pos,k) &&
           xml_append(buf,cap,pos,"</key><string>") && xml_append(buf,cap,pos,v) &&
           xml_append(buf,cap,pos,"</string>");
}

static int xml_kv_pem_data(Pair46Work *w,U *pos,const char *k,const B *der,U derLen) {
    U pemLen=pem_cert46(der,derLen,w->pem,sizeof(w->pem));
    if(!pemLen) return 0;
    if(!xml_append(w->body,P46_BODY_MAX,pos,"<key>") ||
       !xml_append(w->body,P46_BODY_MAX,pos,k) ||
       !xml_append(w->body,P46_BODY_MAX,pos,"</key><data>")) return 0;
    U enc=b64_encode46(w->pem,pemLen,w->body+*pos,P46_BODY_MAX-*pos,0);
    if(!enc) return 0;
    *pos+=enc;
    return xml_append(w->body,P46_BODY_MAX,pos,"</data>");
}

static U finalize_plist(B *buf,U pos) {
    if(pos<4) return 0;
    put32link(buf,pos-4);
    return pos;
}

static U build_set_buid(B *buf,U cap,const char *buid) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","SetValue") ||
       !xml_kv_str(buf,cap,&pos,"Key","UntrustedHostBUID") ||
       !xml_kv_str(buf,cap,&pos,"Value",buid) ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}

static U build_get_devpub(B *buf,U cap) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","GetValue") ||
       !xml_kv_str(buf,cap,&pos,"Key","DevicePublicKey") ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}

static U build_pair_req(Pair46Work *w) {
    U pos=4;
    if(!xml_start_plist(w->body,P46_BODY_MAX,&pos) ||
       !xml_kv_str(w->body,P46_BODY_MAX,&pos,"Label","CEProbe") ||
       !xml_append(w->body,P46_BODY_MAX,&pos,"<key>PairRecord</key><dict>") ||
       !xml_kv_pem_data(w,&pos,"DeviceCertificate",w->devDer,w->devDerLen) ||
       !xml_kv_pem_data(w,&pos,"HostCertificate",w->hostDer,w->hostDerLen) ||
       !xml_kv_str(w->body,P46_BODY_MAX,&pos,"HostID",(const char*)w->hostId) ||
       !xml_kv_pem_data(w,&pos,"RootCertificate",w->rootDer,w->rootDerLen) ||
       !xml_kv_str(w->body,P46_BODY_MAX,&pos,"SystemBUID",(const char*)w->systemBuid) ||
       !xml_append(w->body,P46_BODY_MAX,&pos,"</dict>") ||
       !xml_kv_str(w->body,P46_BODY_MAX,&pos,"ProtocolVersion","2") ||
       !xml_kv_str(w->body,P46_BODY_MAX,&pos,"Request","Pair") ||
       !xml_append(w->body,P46_BODY_MAX,&pos,
           "<key>PairingOptions</key><dict><key>ExtendedPairingErrors</key><true/></dict>"
           "</dict></plist>")) return 0;
    return finalize_plist(w->body,pos);
}

static U build_start_session(B *buf,U cap,const char *hostId,const char *buid) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","StartSession") ||
       !xml_kv_str(buf,cap,&pos,"HostID",hostId) ||
       !xml_kv_str(buf,cap,&pos,"SystemBUID",buid) ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}

static U build_query_type(B *buf,U cap) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","QueryType") ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}

static U build_stop_session(B *buf,U cap,const char *sessId) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","StopSession") ||
       !xml_kv_str(buf,cap,&pos,"SessionID",sessId) ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}

typedef struct {
    U errorCode;
#ifdef NEXT684
    U invalidPair;
#endif
    const B *valPtr;
    U valLen;
    U hasValue;
    U typeOk;
    U enableSsl;
    U hasEnableSsl;
    U sessIdLen;
} PlistOut46;

static void xml_skip_ws(const B **at,const B *end) {
    while(*at<end && (**at==32 || **at==9 || **at==10 || **at==13)) (*at)++;
}

static int xml_lit(const B **at,const B *end,const char *s) {
    xml_skip_ws(at,end);
    const B *p=*at;
    while(*s) if(p==end || *p++!=(B)*s++) return 0;
    *at=p;
    return 1;
}

static int xml_eq(const B *s,U n,const char *lit) {
    for(U i=0;i<n;i++) if(!lit[i] || s[i]!=(B)lit[i]) return 0;
    return !lit[n];
}

static int xml_read_tag_text(const B **at,const B *end,const char *open,const char *close,
                             const B **valOut,U *lenOut) {
    if(!xml_lit(at,end,open)) return 0;
    const B *v=*at;
    while(*at<end && **at!='<') (*at)++;
    *valOut=v; *lenOut=(U)(*at-v);
    const B *p=*at;
    while(*close) if(p==end || *p++!=(B)*close++) return 0;
    *at=p;
    return 1;
}

static int xml_skip_value(const B **at,const B *end) {
    xml_skip_ws(at,end);
    if(*at>=end || **at!='<') return 0;
    U depth=0;
    for(;;) {
        while(*at<end && **at!='<') (*at)++;
        if(*at>=end) return 0;
        (*at)++; /* skip '<' */
        if(*at>=end) return 0;
        if(**at=='/' ) {
            while(*at<end && **at!='>') (*at)++;
            if(*at>=end) return 0;
            (*at)++;
            if(!depth) return 0;
            depth--;
            if(!depth) return 1;
        } else {
            B prev=0;
            while(*at<end && **at!='>') { prev=**at; (*at)++; }
            if(*at>=end) return 0;
            (*at)++;
            if(prev!='/') {
                if(++depth>8) return 0;
            } else if(!depth) return 1;
        }
    }
}

static U plist46_scan(const B *xml,U n,PlistOut46 *out,B *sessBuf,U sessCap) {
    memset(out,0,sizeof(*out));
    const B *p=xml,*end=xml+n;
    if(xml_lit(&p,end,"bplist00")) { out->errorCode=5; return 4; }
    if(xml_lit(&p,end,"<?xml")) {
        while(p<end && *p!='?') p++;
        if(!xml_lit(&p,end,"?>")) return 4;
    }
    if(xml_lit(&p,end,"<!DOCTYPE")) {
        while(p<end && *p!='>' && *p!='<' && *p!='[') p++;
        if(!xml_lit(&p,end,">")) return 4;
    }
    if(!xml_lit(&p,end,"<plist")) return 4;
    while(p<end && *p!='>') p++;
    if(p==end) return 4;
    p++;
    if(xml_lit(&p,end,"<dict/>")) return xml_lit(&p,end,"</plist>") && (xml_skip_ws(&p,end),p==end)?0:4;
    if(!xml_lit(&p,end,"<dict>")) return 4;

    while(!xml_lit(&p,end,"</dict>")) {
        const B *k=0,*v=0;
        U kLen=0,vLen=0;
        if(!xml_read_tag_text(&p,end,"<key>","</key>",&k,&kLen) || !kLen) return 4;
        if(xml_eq(k,kLen,"Error")) {
            if(xml_read_tag_text(&p,end,"<string>","</string>",&v,&vLen)) {
                if(xml_eq(v,vLen,"PairingDialogResponsePending")) out->errorCode=1;
                else if(xml_eq(v,vLen,"PasswordProtected")) out->errorCode=2;
                else if(xml_eq(v,vLen,"UserDeniedPairing")) out->errorCode=3;
#ifdef NEXT684
                else if(xml_eq(v,vLen,"InvalidHostID") || xml_eq(v,vLen,"InvalidPairRecord")) {
                    out->errorCode=4;
                    out->invalidPair=1;
                }
#endif
                else out->errorCode=4;
            } else if(xml_read_tag_text(&p,end,"<integer>","</integer>",&v,&vLen)) {
                out->errorCode=4;
            } else return 4;
        } else if(xml_eq(k,kLen,"Value")) {
            if(xml_read_tag_text(&p,end,"<data>","</data>",&v,&vLen)) {
                out->valPtr=v; out->valLen=vLen; out->hasValue=1;
            } else if(!xml_skip_value(&p,end)) return 4;
        } else if(xml_eq(k,kLen,"Type")) {
            if(!xml_read_tag_text(&p,end,"<string>","</string>",&v,&vLen)) return 4;
            if(xml_eq(v,vLen,"com.apple.mobile.lockdown")) out->typeOk=1;
        } else if(xml_eq(k,kLen,"EnableSessionSSL")) {
            if(xml_lit(&p,end,"<true/>") || xml_lit(&p,end,"<true />")) {
                out->enableSsl=1; out->hasEnableSsl=1;
            } else if(xml_lit(&p,end,"<false/>") || xml_lit(&p,end,"<false />")) {
                out->enableSsl=0; out->hasEnableSsl=1;
            } else return 4;
        } else if(xml_eq(k,kLen,"SessionID")) {
            if(!xml_read_tag_text(&p,end,"<string>","</string>",&v,&vLen)) return 4;
            if(!vLen || vLen>=sessCap) return 4;
            for(U i=0;i<vLen;i++) {
                B c=v[i];
                if(c<0x21 || c>0x7e || c=='<' || c=='>' || c=='&' || c=='"' || c=='\'') return 4;
                sessBuf[i]=c;
            }
            sessBuf[vLen]=0;
            out->sessIdLen=vLen;
        } else {
            if(!xml_skip_value(&p,end)) return 4;
        }
    }
    if(!xml_lit(&p,end,"</plist>")) return 4;
    xml_skip_ws(&p,end);
    return p==end?0:4;
}

static U plist46_exchange_plain(Pair46Work *w,U reqTotalLen,U *respLen,U limitMs) {
    U rc=mux46_send_all(&w->mux,w->body,reqTotalLen);
    if(rc) return rc;
    B hdr[4];
    rc=mux46_read_exact(&w->mux,hdr,4,limitMs);
    if(rc) return rc;
    U n=be16word(hdr);
    if(!n || n>P46_BODY_MAX-4) return 4;
    rc=mux46_read_exact(&w->mux,w->body,n,limitMs);
    if(rc) return rc;
    *respLen=n;
    return 0;
}

// ---------- BearSSL TLS 1.2 stream pump ----------
static U tls46_pump(Pair46Work *w,U startMs,U limitMs) {
    U st=br_ssl_engine_current_state(&w->c.eng);
    if(st&BR_SSL_CLOSED) return 1;
    if(st&BR_SSL_SENDREC) {
        size_t n=0;
        B *p=br_ssl_engine_sendrec_buf(&w->c.eng,&n);
        if(!p || !n) return 4;
        U rc=mux46_send_all(&w->mux,p,(U)n);
        if(rc) return rc;
        br_ssl_engine_sendrec_ack(&w->c.eng,n);
        return 0;
    }
    if(st&BR_SSL_RECVREC) {
        size_t n=0;
        B *p=br_ssl_engine_recvrec_buf(&w->c.eng,&n);
        if(!p || !n) return 4;
        if(!w->mux.tcpLen) {
            if(w->mux.finSeen || w->mux.rstSeen) return 10;
            U rc=mux46_step_in(&w->mux,startMs,limitMs);
            if(rc) return rc;
            if(!w->mux.tcpLen) return 0;
        }
        U take=w->mux.tcpLen>(U)n?(U)n:w->mux.tcpLen;
        memcpy(p,w->mux.tcpIn+w->mux.tcpOff,take);
        w->mux.tcpOff+=take; w->mux.tcpLen-=take;
        if(!w->mux.tcpLen) w->mux.tcpOff=0;
        br_ssl_engine_recvrec_ack(&w->c.eng,take);
        return 0;
    }
    return 0;
}

static U tls46_handshake(Pair46Work *w) {
    U start=GetTickCount();
    for(;;) {
        U st=br_ssl_engine_current_state(&w->c.eng);
        if(st&BR_SSL_CLOSED) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(st&BR_SSL_SENDAPP) return 0;
        if(stopped16(w->mux.s)) return 9;
        if(GetTickCount()-start>=P46_TLS_MS) return 3;
        U rc=tls46_pump(w,start,P46_TLS_MS);
        if(rc==10) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(rc && rc!=1) return rc;
    }
}

static U tls46_send_all(Pair46Work *w,const B *data,U len) {
    U start=GetTickCount(),sent=0;
    while(sent<len) {
        U st=br_ssl_engine_current_state(&w->c.eng);
        if(st&BR_SSL_CLOSED) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(st&BR_SSL_SENDAPP) {
            size_t n=0;
            B *p=br_ssl_engine_sendapp_buf(&w->c.eng,&n);
            if(!p || !n) return 4;
            U take=(len-sent)>(U)n?(U)n:(len-sent);
            memcpy(p,data+sent,take);
            br_ssl_engine_sendapp_ack(&w->c.eng,take);
            br_ssl_engine_flush(&w->c.eng,0);
            sent+=take;
        }
        if(stopped16(w->mux.s)) return 9;
        if(GetTickCount()-start>=P46_STEP_MS) return 3;
        U rc=tls46_pump(w,start,P46_STEP_MS);
        if(rc==10) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(rc && rc!=1) return rc;
    }
    while(br_ssl_engine_current_state(&w->c.eng)&BR_SSL_SENDREC) {
        if(stopped16(w->mux.s)) return 9;
        if(GetTickCount()-start>=P46_STEP_MS) return 3;
        U rc=tls46_pump(w,start,P46_STEP_MS);
        if(rc==10) return 3;
        if(rc && rc!=1) return rc;
    }
    return 0;
}

static U tls46_recv_plist(Pair46Work *w,U *outLen) {
    B hdr[4];
    U start=GetTickCount(),hdrUsed=0,used=0,total=0;
    for(;;) {
        U st=br_ssl_engine_current_state(&w->c.eng);
        if(st&BR_SSL_RECVAPP) {
            size_t n=0;
            B *p=br_ssl_engine_recvapp_buf(&w->c.eng,&n);
            if(!p || !n) return 4;
            if(hdrUsed<4u) {
                U take=(U)n>(4u-hdrUsed)?(4u-hdrUsed):(U)n;
                memcpy(hdr+hdrUsed,p,take);
                br_ssl_engine_recvapp_ack(&w->c.eng,take);
                hdrUsed+=take;
                if(hdrUsed==4u) {
                    total=be16word(hdr);
                    if(!total || total>P46_BODY_MAX) return 4;
                }
                continue;
            }
            U take=(U)n>(total-used)?(total-used):(U)n;
            memcpy(w->body+used,p,take);
            br_ssl_engine_recvapp_ack(&w->c.eng,take);
            used+=take;
            if(used==total) {
                *outLen=total;
                return 0;
            }
            continue;
        }
        if(st&BR_SSL_CLOSED) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(stopped16(w->mux.s)) return 9;
        if(GetTickCount()-start>=P46_STEP_MS) return 3;
        U rc=tls46_pump(w,start,P46_STEP_MS);
        if(rc==10) {
            w->mux.s->pair.tlsErr=(U)br_ssl_engine_last_error(&w->c.eng);
            return 12;
        }
        if(rc && rc!=1) return rc;
    }
}

#ifdef CSM50
// After the first CSM or an invalid header, the TLS record can still
// contain bytes. Release a pending app buffer before requesting shutdown.
// Nothing from the discarded tail is interpreted, copied or reported.
static int discard50(Pair46Work *w) {
    size_t n=0;
    if(!br_ssl_engine_recvapp_buf(&w->c.eng,&n) || !n) return 0;
    br_ssl_engine_recvapp_ack(&w->c.eng,n);
    return 1;
}
#endif
static U tls46_close(Pair46Work *w) {
#ifdef CSM50
    U dropped=0;
    if(w->mux.remote && (br_ssl_engine_current_state(&w->c.eng)&BR_SSL_RECVAPP)) {
        if(!discard50(w)) return 15;
        dropped++;
    }
#endif
    br_ssl_engine_close(&w->c.eng);
    U start=GetTickCount(),flushedClose=0;
    for(;;) {
        U st=br_ssl_engine_current_state(&w->c.eng);
        if(st&BR_SSL_CLOSED) {
            int err=br_ssl_engine_last_error(&w->c.eng);
            if(err) { w->mux.s->pair.tlsErr=(U)err; return 15; }
            return 0;
        }
        if(!(st&BR_SSL_SENDREC)) flushedClose=1;
        if(stopped16(w->mux.s)) return 9;
        if(GetTickCount()-start>=P46_CLOSE_MS) return 15;
#ifdef CSM50
        if(st&BR_SSL_RECVAPP) {
            if(!w->mux.remote || dropped>=4 || !discard50(w)) return 15;
            dropped++;
            continue;
        }
#endif
        U rc=tls46_pump(w,start,P46_CLOSE_MS);
        if(rc==10) {
            int err=br_ssl_engine_last_error(&w->c.eng);
            if(flushedClose && !err) return 0;
            if(err) w->mux.s->pair.tlsErr=(U)err;
            return 15;
        }
        if(rc && rc!=1) return rc;
    }
}

static U load_pre46(Pair46Work *w,const Pair46Pre *pre) {
    if(pre->ready!=1 || pre->rootBits!=2048) return 0;
#ifdef MFI55
    w->authErr=pre->authErr;
    if(pre->authReady==1 && pre->authCertLen>=64 && pre->authCertLen<=AUTH55_CERT_MAX) {
        w->authReady=1;
        w->authCertLen=pre->authCertLen;
        memcpy(w->authCert,pre->authCert,pre->authCertLen);
        memcpy(w->authKey,pre->authKey,32);
#ifdef NEXT670
        if(pre->authP7bLen>=64 && pre->authP7bLen<=AUTH55_CERT_MAX) {
            w->authP7bLen=pre->authP7bLen;
            memcpy(w->authP7b,pre->authP7b,pre->authP7bLen);
        } else w->authP7bLen=0;
#endif
    }
#endif
    if(!pre->plen || pre->plen>256 || !pre->qlen || pre->qlen>256 ||
       !pre->dpLen || pre->dpLen>256 || !pre->dqLen || pre->dqLen>256 ||
       !pre->iqLen || pre->iqLen>256) return 0;
    U privNeed=pre->plen+pre->qlen+pre->dpLen+pre->dqLen+pre->iqLen;
    if(privNeed>sizeof(w->rootPriv)) return 0;
    if(pre->nlen!=256 || !pre->elen || pre->elen>4 || pre->nlen+pre->elen>sizeof(w->rootPub)) return 0;
    if(pre->rootDerLen<100 || pre->rootDerLen>sizeof(w->rootDer) ||
       pre->hostDerLen<100 || pre->hostDerLen>sizeof(w->hostDer)) return 0;
    if(strlen((const char*)pre->hostId)!=36 || strlen((const char*)pre->systemBuid)!=36) return 0;
    U diff=0;
    for(U i=0;i<32;i++) if(pre->tlsSeed[i]!=pre->tlsSeed[32+i]) { diff=1; break; }
    if(!diff) return 0;

    memcpy(w->rootPriv,pre->rootPriv,privNeed);
    w->rootSk.n_bitlen=2048;
    B *qp=w->rootPriv;
    w->rootSk.p=qp; w->rootSk.plen=pre->plen; qp+=pre->plen;
    w->rootSk.q=qp; w->rootSk.qlen=pre->qlen; qp+=pre->qlen;
    w->rootSk.dp=qp; w->rootSk.dplen=pre->dpLen; qp+=pre->dpLen;
    w->rootSk.dq=qp; w->rootSk.dqlen=pre->dqLen; qp+=pre->dqLen;
    w->rootSk.iq=qp; w->rootSk.iqlen=pre->iqLen;

    memcpy(w->rootPub,pre->rootPub,pre->nlen+pre->elen);
    w->rootPk.n=w->rootPub; w->rootPk.nlen=pre->nlen;
    w->rootPk.e=w->rootPub+pre->nlen; w->rootPk.elen=pre->elen;

    w->rootDerLen=pre->rootDerLen;
    memcpy(w->rootDer,pre->rootDer,w->rootDerLen);
    w->hostDerLen=pre->hostDerLen;
    memcpy(w->hostDer,pre->hostDer,w->hostDerLen);
    memcpy(w->hostId,pre->hostId,40);
    memcpy(w->systemBuid,pre->systemBuid,40);
    memcpy(w->seed,pre->tlsSeed,64);
    w->rootDn[0]=0x30; w->rootDn[1]=0x00;
    w->rootTa.dn.data=w->rootDn;
    w->rootTa.dn.len=2;
    w->rootTa.flags=BR_X509_TA_CA;
    w->rootTa.pkey.key_type=BR_KEYTYPE_RSA;
    w->rootTa.pkey.key.rsa=w->rootPk;
    w->rootChain.data=w->rootDer;
    w->rootChain.data_len=w->rootDerLen;
#ifdef NEXT684
    w->pair684Cached=pre->pair684Cached;
    w->devPubFmt684=pre->devPubFmt684;
    w->devPubDerLen684=pre->devPubDerLen684;
    w->devDerLen684=pre->devDerLen684;
    if(pre->pair684Cached && pre->devPubDerLen684>=64 && pre->devPubDerLen684<=sizeof(w->devPubDer)) {
        memcpy(w->devPubDer,pre->devPubDer684,pre->devPubDerLen684);
    }
#endif
#ifdef NEXT692
    memcpy(w->freshHostId692,pre->hostId,40);
    memcpy(w->freshBuid692,pre->systemBuid,40);
    w->phoneCount692=pre->phoneCount692<=PAIR692_MAX_PHONES?pre->phoneCount692:PAIR692_MAX_PHONES;
    for(U i=0;i<w->phoneCount692;i++) {
        w->phones692[i].devPubFmt=pre->phones692[i].devPubFmt;
        w->phones692[i].devPubDerLen=pre->phones692[i].devPubDerLen;
        w->phones692[i].devDerLen=pre->phones692[i].devDerLen;
        memcpy(w->phones692[i].hostId,pre->phones692[i].hostId,40);
        memcpy(w->phones692[i].systemBuid,pre->phones692[i].systemBuid,40);
        if(pre->phones692[i].devPubDerLen<=sizeof(w->phones692[i].devPubDer))
            memcpy(w->phones692[i].devPubDer,pre->phones692[i].devPubDer,pre->phones692[i].devPubDerLen);
    }
#endif
    return 1;
}

static U decode_dev_pub46(Pair46Work *w,const B *b64Ptr,U b64Len) {
    U pemLen=decode_b64_46(b64Ptr,b64Ptr+b64Len,w->pem,sizeof(w->pem));
    if(!pemLen) return 0;
    if(!w->pem[pemLen-1]) pemLen--;
    const B *p=w->pem,*end=w->pem+pemLen;
    U fmt=0;
    if(xml_lit(&p,end,"-----BEGIN RSA PUBLIC KEY-----")) fmt=1;
    else if(xml_lit(&p,end,"-----BEGIN PUBLIC KEY-----")) fmt=2;
    else return 0;
    const B *derStart=p;
    while(p<end && *p!='-') p++;
    const B *derEnd=p;
    if(!xml_lit(&p,end,fmt==1?"-----END RSA PUBLIC KEY-----":"-----END PUBLIC KEY-----")) return 0;
    xml_skip_ws(&p,end);
    if(p!=end) return 0;
    U derLen=decode_b64_46(derStart,derEnd,w->devPubDer,sizeof(w->devPubDer));
    if(!derLen || !parse_pubkey46(w->devPubDer,derLen,fmt,&w->devPk)) return 0;
#ifdef NEXT684
    w->devPubDerLen684=derLen;
#endif
    w->mux.s->pair.devPubFmt=fmt;
    w->mux.s->pair.devPubBits=w->devPk.nlen*8;
    return 1;
}

static U key_eq46(const br_rsa_public_key *a,const br_rsa_public_key *b) {
    if(!a || !b || a->nlen!=b->nlen || a->elen!=b->elen) return 0;
    for(U i=0;i<a->nlen;i++) if(a->n[i]!=b->n[i]) return 0;
    for(U i=0;i<a->elen;i++) if(a->e[i]!=b->e[i]) return 0;
    return 1;
}

static U send_set_buid46(Pair46Work *w,PlistOut46 *out) {
    U reqLen=build_set_buid(w->body,P46_BODY_MAX,(const char*)w->systemBuid);
    U respLen=0;
    if(!reqLen) return 4;
    U rc=plist46_exchange_plain(w,reqLen,&respLen,P46_STEP_MS);
    if(rc) return rc;
    rc=plist46_scan(w->body,respLen,out,w->sessionId,sizeof(w->sessionId));
    if(rc) { if(out->errorCode==5) w->mux.s->pair.remoteErr=5; return rc; }
    if(out->errorCode) { w->mux.s->pair.remoteErr=out->errorCode; return 10; }
    return 0;
}

#ifdef KTLS48
static inline __attribute__((always_inline)) int init_tls46(Pair46Work *w) {
#include "tls_client46.inc"
    return br_ssl_client_reset(&w->c,0,0);
}
#include "ktls48.h"
#endif
#ifdef KIT47
#include "kit47.h"
#endif
static U pair46(const LinkHost *a,U tx,U rx,B *b,LinkState *s,U *cleanup) {
    volatile Pair46Stat *ps=&s->pair;
    U res=2,closeRc=0,reqLen=0,respLen=0;
    Pair46Work *w=0;
    PlistOut46 out;
#ifdef NEXT684
    U usedFast684=0;
#endif

    ps->stage=1;
#ifdef KTLS48
    const U workBytes=2*sizeof(Pair46Work);
#else
    const U workBytes=sizeof(Pair46Work);
#endif
    w=LocalAlloc(0x40,workBytes);
    if(!w) goto done;
    w->mux.a=a; w->mux.tx=tx; w->mux.rx=rx; w->mux.b=b; w->mux.s=s; w->mux.cleanup=cleanup;
    w->mux.frame=w->frame; w->mux.tcpIn=w->tcpIn; w->mux.rxBuf=w->rxBuf;

    if(!load_pre46(w,&s->pairPre)) goto done;
#ifdef KTLS48
    // Two independent 256-bit halves of the pre-generated 512-bit seed.
    memcpy(w[1].seed,w->seed+32,32);
#endif
    wipe46(&s->pairPre,sizeof(s->pairPre));
    ps->preValid=1;

#ifdef NEXT692
    /* Smart multi-phone auto-connect: probe plain GetValue(DevicePublicKey) first (~20 ms, zero prompt).
       If matched in saved multi-phone table -> load that phone's HostID/SystemBUID and jump to StartSession.
       If not matched -> continue seamlessly into fresh Pair using pre-generated fresh UUIDs. */
    if(w->phoneCount692>0) {
        ps->stage=2;
        s->after.step=15;
        res=mux46_connect(&w->mux,P46_STEP_MS);
        if(res) goto done;
        reqLen=build_get_devpub(w->body,P46_BODY_MAX); respLen=0;
        if(!reqLen) { res=4; goto done; }
        res=plist46_exchange_plain(w,reqLen,&respLen,P46_STEP_MS);
        if(res) goto done;
        res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
        if(res) { if(out.errorCode==5) ps->remoteErr=5; goto done; }
        if(out.errorCode) { ps->remoteErr=out.errorCode; res=10; goto done; }
        if(!out.hasValue || !decode_dev_pub46(w,out.valPtr,out.valLen)) { res=5; goto done; }
        for(U pi=0;pi<w->phoneCount692;pi++) {
            if(w->phones692[pi].devPubFmt==ps->devPubFmt &&
               w->phones692[pi].devPubDerLen==w->devPubDerLen684 &&
               w->devPubDerLen684>=64 && w->devPubDerLen684<=sizeof(w->devPubDer) &&
               memcmp(w->phones692[pi].devPubDer,w->devPubDer,w->devPubDerLen684)==0) {
                memcpy(w->hostId,w->phones692[pi].hostId,40);
                memcpy(w->systemBuid,w->phones692[pi].systemBuid,40);
                w->devDerLen=w->phones692[pi].devDerLen;
                ps->devDerLen=w->devDerLen;
                res=mux46_close(&w->mux);
                if(res) goto done;
                usedFast684=1;
                s->pairFastTry684=1;
                goto stage4_684;
            }
        }
        /* Unknown/new phone: already connected on port 62078 with devPk parsed; set fresh BUID & sign cert. */
        memcpy(w->hostId,w->freshHostId692,40);
        memcpy(w->systemBuid,w->freshBuid692,40);
        res=send_set_buid46(w,&out);
        if(res) goto done;
        w->devDerLen=sign_lockdown_x509_46(w->devDer,sizeof(w->devDer),w->tbs,sizeof(w->tbs),
                                           3,2,&w->devPk,&w->rootSk);
        if(!w->devDerLen) { res=5; goto done; }
        ps->devDerLen=w->devDerLen;
        goto stage3_692;
    }
pair684_fresh:
#elif defined(NEXT684)
    if(w->pair684Cached && w->devPubDerLen684>=64 && w->devPubDerLen684<=sizeof(w->devPubDer) &&
       (w->devPubFmt684==1 || w->devPubFmt684==2) &&
       parse_pubkey46(w->devPubDer,w->devPubDerLen684,w->devPubFmt684,&w->devPk)) {
        usedFast684=1;
        s->pairFastTry684=1;
        ps->devPubFmt=w->devPubFmt684;
        ps->devPubBits=w->devPk.nlen*8;
        ps->devDerLen=w->devDerLen684;
        goto stage4_684;
    }
pair684_fresh:
#endif

    // Stage 2: Connect port 62078, SetValue(UntrustedHostBUID), GetValue(DevicePublicKey), sign DeviceCertificate
    ps->stage=2;
    s->after.step=15;
    res=mux46_connect(&w->mux,P46_STEP_MS);
    if(res) goto done;

    res=send_set_buid46(w,&out);
    if(res) goto done;

    reqLen=build_get_devpub(w->body,P46_BODY_MAX); respLen=0;
    if(!reqLen) { res=4; goto done; }
    res=plist46_exchange_plain(w,reqLen,&respLen,P46_STEP_MS);
    if(res) goto done;
    res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
    if(res) { if(out.errorCode==5) ps->remoteErr=5; goto done; }
    if(out.errorCode) { ps->remoteErr=out.errorCode; res=10; goto done; }
    if(!out.hasValue || !decode_dev_pub46(w,out.valPtr,out.valLen)) { res=5; goto done; }

    w->devDerLen=sign_lockdown_x509_46(w->devDer,sizeof(w->devDer),w->tbs,sizeof(w->tbs),
                                       3,2,&w->devPk,&w->rootSk);
    if(!w->devDerLen) { res=5; goto done; }
    ps->devDerLen=w->devDerLen;
#ifdef NEXT692
stage3_692:
#endif

    // Stage 3: Standard user-consented Pair with retry on Pending / PasswordProtected
    ps->stage=3;
    s->after.step=16;
    U pairStart=GetTickCount(),paired=0,lastErr=0;
    for(U attempt=1;attempt<=45;attempt++) {
        if(attempt>1) {
            if(GetTickCount()-pairStart>=P46_PAIR_MS) break;
            res=sleep_poll46(s,1000);
            if(res) goto done;
            if(GetTickCount()-pairStart>=P46_PAIR_MS) break;
            res=mux46_connect(&w->mux,P46_STEP_MS);
            if(res) goto done;
            res=send_set_buid46(w,&out);
            if(res) goto done;
        }
        ps->pairAttempts=attempt;
        reqLen=build_pair_req(w);
        if(!reqLen) { res=4; goto done; }
        res=plist46_exchange_plain(w,reqLen,&respLen,P46_TLS_MS);
        if(res) goto done;
        res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
        if(res) { if(out.errorCode==5) ps->remoteErr=5; goto done; }
        (void)mux46_close(&w->mux);
        if(!out.errorCode) { paired=1; break; }
        lastErr=out.errorCode;
        ps->remoteErr=lastErr;
        if(lastErr==1) { ps->pendingCount++; continue; }
        if(lastErr==2) { ps->lockedCount++; continue; }
        res=(lastErr==3)?6:10;
        goto done;
    }
    ps->pairMs=GetTickCount()-pairStart;
    if(!paired) {
        res=(lastErr==2)?7:8;
        goto done;
    }

    // Stage 4: Fresh TCP connection -> StartSession -> EnableSessionSSL
#ifdef NEXT684
stage4_684:
#endif
    ps->stage=4;
    s->after.step=17;
    U sessStart=GetTickCount();
    res=mux46_connect(&w->mux,P46_STEP_MS);
    if(res) goto done;
    reqLen=build_start_session(w->body,P46_BODY_MAX,(const char*)w->hostId,(const char*)w->systemBuid);
    if(!reqLen) { res=4; goto done; }
    res=plist46_exchange_plain(w,reqLen,&respLen,P46_STEP_MS);
    if(res) {
        goto done;
    }
    res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
    if(res) {
        if(out.errorCode==5) ps->remoteErr=5;
        goto done;
    }
    ps->startSessMs=GetTickCount()-sessStart;
    if(out.errorCode) {
        ps->remoteErr=out.errorCode; res=10;
#ifdef NEXT684
        /* Only explicit trust revocation before TLS permits a new consent prompt.
           Lock, I/O, TLS or peer-key failures must not replace the trusted record. */
        if(usedFast684 && out.invalidPair && out.errorCode==4) goto pair684_fb;
#endif
        goto done;
    }
    if(!out.hasEnableSsl || !out.enableSsl || !out.sessIdLen) {
        res=11;
        goto done;
    }
    ps->enableSsl=1;
    ps->sessIdLen=out.sessIdLen;

    // Stage 5: BearSSL TLS 1.2 mutual auth over live Lockdown TCP stream
    ps->stage=5;
#ifdef KTLS48
    U tlsStart=GetTickCount();
    if(!init_tls46(w)) {
        res=12;
        goto done;
    }
#else
#include "tls_client46.inc"
    if(!br_ssl_client_reset(&w->c,0,0)) { res=12; goto done; }
#endif
    res=tls46_handshake(w);
    ps->tlsMs=GetTickCount()-tlsStart;
    if(res) {
        goto done;
    }

    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(&w->c.eng,&sp);
    ps->tlsVer=sp.version;
    ps->tlsSuite=sp.cipher_suite;
    wipe46(&sp,sizeof(sp));
    if(ps->tlsVer!=BR_TLS12) {
        res=12;
        goto done;
    }
    if(w->xc.pkey.key_type!=BR_KEYTYPE_RSA || !key_eq46(&w->xc.pkey.key.rsa,&w->devPk)) {
        res=13;
        goto done;
    }
    ps->peerKeyMatch=1;
#ifdef NEXT684
    if(usedFast684) {
        s->pairFastOk684=1;
    } else if(ps->devPubFmt>=1 && ps->devPubFmt<=2 &&
              w->devPubDerLen684>=64 && w->devPubDerLen684<=sizeof(s->pairOut684.devPubDer) &&
              w->devDerLen>=100 && w->devDerLen<=1024) {
        s->pairOut684.devPubFmt=ps->devPubFmt;
        s->pairOut684.devPubDerLen=w->devPubDerLen684;
        s->pairOut684.devDerLen=w->devDerLen;
        memcpy(s->pairOut684.devPubDer,w->devPubDer,w->devPubDerLen684);
#ifdef NEXT692
        memcpy(s->pairOut684.hostId,w->hostId,40);
        memcpy(s->pairOut684.systemBuid,w->systemBuid,40);
#endif
        __asm__ __volatile__("" ::: "memory");
        s->pairOut684.ready=1;
        s->pairOutSet684=1;
    }
    goto stage6_684;
pair684_fb:
    /* No TLS engine has consumed this connection's fresh seed yet. */
    res=mux46_close(&w->mux);
    if(res) goto done;
    ps->remoteErr=0; ps->enableSsl=0; ps->sessIdLen=0;
    ps->tlsErr=0; ps->tlsVer=0; ps->tlsSuite=0; ps->peerKeyMatch=0;
    ps->devPubFmt=0; ps->devPubBits=0; ps->devDerLen=0;
    usedFast684=0; w->pair684Cached=0; s->pairFallback684=1;
#ifdef NEXT692
    memcpy(w->hostId,w->freshHostId692,40);
    memcpy(w->systemBuid,w->freshBuid692,40);
#endif
    goto pair684_fresh;
stage6_684:
#endif

    // Stage 6: Encrypted read-only QueryType over TLS 1.2
    ps->stage=6;
    s->after.step=18;
    reqLen=build_query_type(w->body,P46_BODY_MAX);
    if(!reqLen) { res=4; goto done; }
    res=tls46_send_all(w,w->body,reqLen);
    if(res) goto done;
    res=tls46_recv_plist(w,&respLen);
    if(res) goto done;
    res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
    if(res) { if(out.errorCode==5) ps->remoteErr=5; goto done; }
    if(out.errorCode) { ps->remoteErr=out.errorCode; res=14; goto done; }
    if(!out.typeOk) { res=14; goto done; }
    ps->encQueryOk=1;
    ps->encQueryBody=respLen;
#ifdef KIT47
    // A complete negative reply still allows orderly StopSession and sampling.
    if(service47(w)) { res=16; goto done; }
#endif

    // Stage 7: Encrypted StopSession -> TLS close_notify -> USBMUX RST
    ps->stage=7;
    reqLen=build_stop_session(w->body,P46_BODY_MAX,(const char*)w->sessionId);
    if(!reqLen) { res=4; goto done; }
    res=tls46_send_all(w,w->body,reqLen);
    if(res) goto done;
    res=tls46_recv_plist(w,&respLen);
    if(res) goto done;
    res=plist46_scan(w->body,respLen,&out,w->sessionId,sizeof(w->sessionId));
    if(res) { if(out.errorCode==5) ps->remoteErr=5; goto done; }
    if(out.errorCode) { ps->remoteErr=out.errorCode; res=15; goto done; }
    ps->stopSessOk=1;

    res=tls46_close(w);
    if(res) goto done;
    ps->tlsClosed=1;

    closeRc=mux46_close(&w->mux);
    if(closeRc) { res=closeRc; goto done; }
    s->query.closed=1;
    s->query.stage=4;
    s->query.tx=ps->txTotal;
    s->query.rx=ps->rxTotal;
    s->query.reads=ps->muxReads;
    s->query.body=ps->encQueryBody;
    s->query.result=1;
    res=1;

done:
    if(w) {
        if(w->mux.tcpOpen) (void)mux46_close(&w->mux);
        wipe46(w,workBytes);
        U workClean=all_zero46((const volatile B*)w,workBytes);
        if(LocalFree(w)) *cleanup|=8;
        wipe46(&s->pairPre,sizeof(s->pairPre));
        ps->dllWiped=workClean && all_zero46((const volatile B*)&s->pairPre,sizeof(s->pairPre));
    } else {
        wipe46(&s->pairPre,sizeof(s->pairPre));
        ps->dllWiped=all_zero46((const volatile B*)&s->pairPre,sizeof(s->pairPre));
    }
    ps->result=res;
    return res;
}

static U link17(const LinkHost *a,U tx,U rx,B *b,LinkState *s,U *cleanup) {
    U rc=pair46(a,tx,rx,b,s,cleanup);
    return s->link.result?s->link.result:(rc?rc:2);
}
