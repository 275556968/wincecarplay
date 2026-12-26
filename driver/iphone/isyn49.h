// One wired iAP2 link negotiation inside the already authenticated CarKit
// TLS connection. No session payloads, retries or identity messages.
// The phone may omit its marker. Accept at most one, then one SYN+ACK.
// The framing and wired role were checked against DiPlay Iap2LinkEngine
// and Iap2LinkChannel (bf1238ee). Offer exactly one control version.
// The 5.8 comparison never negotiates a fallback or sends control messages.
#if defined(V1AUTH59)
#define SYN49_CONTROL 1
#elif defined(V158)
enum { SYN49_CONTROL=CONTROL_VERSION58 };
#else
#define SYN49_CONTROL 2
#endif
enum {
    SYN49_SEQ=99, SYN49_MAX=1024, SYN49_WAIT=2400,
    S49_OK=1, S49_SEND=2, S49_TIMEOUT=3, S49_IO=4, S49_HEADER=5,
    S49_LENGTH=6, S49_BODY=7, S49_RESET=8, S49_SEQUENCE=9,
    S49_PARAMS=10, S49_ACK_FAIL=11, S49_STOP=12
};
static const B marker49[]={0xff,0x55,2,0,0xee,0x10};

static B check49(const B *p,U len) {
    U sum=0;
    for(U i=0;i<len;i++) sum+=p[i];
    return (B)(0u-sum);
}
static void header49(B *p,U size,U flags,U ack) {
    p[0]=0xff; p[1]=0x5a;
    put16link(p+2,size);
    p[4]=(B)flags; p[5]=SYN49_SEQ; p[6]=(B)ack; p[7]=0;
    p[8]=check49(p,8);
}
// Return zero for a prefix. Reject malformed frames before using the
// remote sequence number. The private TLS workspace owns all receive data.
static U parse49(LinkState *s,const B *p,U n,U *seq) {
    if(n<2) return 0;
    if(p[0]==0xff && p[1]==0x55) {
        if(n<sizeof(marker49)) return 0;
        for(U i=0;i<sizeof(marker49);i++) if(p[i]!=marker49[i]) return S49_HEADER;
        s->synMarker=1;
        n-=sizeof(marker49); p+=sizeof(marker49);
    }
    if(n<2) return 0;
    if(p[0]!=0xff || p[1]!=0x5a) return S49_HEADER;
    if(n<9) return 0;
    if(check49(p,9)) return S49_HEADER;
    U len=get16link(p+2);
    if(len<9 || len>SYN49_MAX) return S49_LENGTH;
    if(p[4]&16) return S49_RESET;
    if(p[4]!=0xc0 || p[6]!=SYN49_SEQ || p[7]!=0) return S49_SEQUENCE;
    if(len<20 || (len-20)%3u) return S49_LENGTH;
    if(n<len) return 0;
    if(check49(p+9,len-9)) return S49_BODY;
    if(p[9]!=1 || !p[10] || get16link(p+11)<=10) return S49_PARAMS;
    U seen[8]={0},count=0,version=0;
    for(U at=19;at<len-1;at+=3) {
        U id=p[at],mask=1u<<(id&31);
        if(!id || (seen[id>>5]&mask)) return S49_PARAMS;
        seen[id>>5]|=mask;
        if(!p[at+1]) {
            if(version || !p[at+2]) return S49_PARAMS;
            version=p[at+2];
        }
        count++;
    }
    s->synSessions=count; s->synControl=version;
    s->synWindow=p[10]; s->synLimit=get16link(p+11);
    *seq=p[5];
    s->synValid=1;
    return S49_OK;
}
static U exchange49(Pair46Work *v) {
    LinkState *s=v->mux.s;
    B *q=v->body;
    memcpy(q,marker49,sizeof(marker49));
    B *frame=q+sizeof(marker49);
    header49(frame,23,0x80,0);
    B *cfg=frame+9;
    cfg[0]=1; cfg[1]=4; put16link(cfg+2,SYN49_MAX);
    for(U i=4;i<10;i++) cfg[i]=0;
    cfg[10]=10; cfg[11]=0; cfg[12]=SYN49_CONTROL;
    cfg[13]=check49(cfg,13);
    s->synIO=tls46_send_all(v,q,sizeof(marker49)+23);
    if(s->synIO) return s->synIO==9?S49_STOP:S49_SEND;
    s->synSent=1;
    U start=GetTickCount(),used=0,peerSeq=0;
    _Static_assert(SYN49_MAX+sizeof(marker49)<=P46_BODY_MAX,"sync buffer capacity");
    for(;;) {
        if(stopped16(s)) return S49_STOP;
        if(GetTickCount()-start>=SYN49_WAIT) return S49_TIMEOUT;
        U st=br_ssl_engine_current_state(&v->c.eng);
        if(st&BR_SSL_RECVAPP) {
            size_t n=0;
            B *p=br_ssl_engine_recvapp_buf(&v->c.eng,&n);
            if(!p || !n) return S49_IO;
            U room=SYN49_MAX+sizeof(marker49)-used;
            U take=n>room?room:(U)n;
            memcpy(q+used,p,take);
            used+=take;
            s->synBytes=used;
#ifdef CSM50
            // Preserve any following frame in the same TLS record.
            U parsed=parse49(s,q,used,&peerSeq);
            if(parsed==S49_OK) {
                U prefix=s->synMarker?sizeof(marker49):0;
                U end=prefix+get16link(q+prefix+2);
                if(end>used || end<=used-take) return S49_LENGTH;
                s->synBytes=end;
                br_ssl_engine_recvapp_ack(&v->c.eng,end-(used-take));
            } else br_ssl_engine_recvapp_ack(&v->c.eng,n);
#else
            // No follow-up application data is processed or logged.
            br_ssl_engine_recvapp_ack(&v->c.eng,n);
            U parsed=parse49(s,q,used,&peerSeq);
#endif
            if(parsed==S49_OK) break;
            if(parsed) return parsed;
            if(take==room) return S49_LENGTH;
            continue;
        }
        if(st&BR_SSL_CLOSED) return S49_IO;
        U rc=tls46_pump(v,start,SYN49_WAIT);
        if(rc && rc!=1) {
            s->synIO=rc;
            return rc==9?S49_STOP:rc==3?S49_TIMEOUT:S49_IO;
        }
    }
    if(stopped16(s)) return S49_STOP;
#ifdef CSM50
    // Leave the exact peer SYN intact in case a retransmission arrives.
    q=v->body+1040;
#endif
    header49(q,9,0x40,peerSeq);
    s->synIO=tls46_send_all(v,q,9);
    if(s->synIO) return s->synIO==9?S49_STOP:S49_ACK_FAIL;
    s->synAck=1;
#ifdef V1AUTH59
    // Control v1 starts with accessory authentication. The peer's SYN+ACK
    // sequence is the acknowledgement carried by our first data frame; our
    // first CSM packet uses the sequence after the pure link ACK.
    v->authPeer=(B)peerSeq;
    v->authTxSeq=(B)SYN49_SEQ;
    v->authRxSeq=(B)(peerSeq+1);
    v->authPendLen=0;
    v->authMsgLen=0;
    v->authLinkLen=0;
    v->authLinkNeed=0;
#endif
    return S49_OK;
}
