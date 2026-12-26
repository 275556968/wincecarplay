// 5.0: classify the first inbound iAP2 control session message. No CSM
// response, no identity claims, no storage of identifiers, bodies or IDs.
// The only optional write is a single link ACK for an exact SYN+ACK retry.
enum {
    CM50_WAIT=3000, CM50_LIMIT=4056, CM50_PACKETS=8,
    CM_OK=1, CM_UNSUPPORTED=2, CM_TIMEOUT=3, CM_IO=4, CM_HEADER=5,
    CM_LENGTH=6, CM_CHECKSUM=7, CM_RESET=8, CM_SEQUENCE=9, CM_SESSION=10,
    CM_FRAMING=11, CM_RETRY=12, CM_BOUND=13, CM_STOP=14
};
static U classify50(U type) {
    if(type==0x1d00) return 1;                  // StartIdentification
    if(type==0xaa00 || type==0xaa02) return 2; // authentication request
    if(type==0xaa04 || type==0xaa05) return 3; // authentication status
    if(type==0x1d02 || type==0x1d03) return 4; // identification status
    return 5;
}
static U receive50(Pair46Work *v) {
    LinkState *s=v->mux.s;
    const B *syn=v->body+(s->synMarker?sizeof(marker49):0);
    U synLen=get16link(syn+2),peer=syn[5],start=GetTickCount();
    if(s->synControl!=SYN49_CONTROL || synLen<23 || synLen>SYN49_MAX) return CM_UNSUPPORTED;
    U offered=0;
    for(U i=19;i+2<synLen-1;i+=3)
        if(syn[i]==10 && !syn[i+1] && syn[i+2]==SYN49_CONTROL) offered=1;
    if(!offered) return CM_UNSUPPORTED;
    // The sync frame remains intact in the first 1030 bytes. Retain only
    // a single link frame and the six-byte CSM header across fragments.
    _Static_assert(1040+SYN49_MAX+6<=P46_BODY_MAX,"CSM private buffer");
    B *frame=v->body+1040,*head=frame+SYN49_MAX;
    U received=0,target=9,total=0,packets=0;
    for(;;) {
        if(stopped16(s)) return CM_STOP;
        if(GetTickCount()-start>=CM50_WAIT) return CM_TIMEOUT;
        U state=br_ssl_engine_current_state(&v->c.eng);
        if(!(state&BR_SSL_RECVAPP)) {
            if(state&BR_SSL_CLOSED) return CM_IO;
            U rc=tls46_pump(v,start,CM50_WAIT);
            if(!rc || rc==1) continue;
            s->cmIO=rc;
            return rc==9?CM_STOP:rc==3?CM_TIMEOUT:CM_IO;
        }
        size_t n=0;
        B *src=br_ssl_engine_recvapp_buf(&v->c.eng,&n);
        if(!src || !n) return CM_IO;
        U take=target-received;
        if(n<take) take=(U)n;
        memcpy(frame+received,src,take);
        received+=take;
        br_ssl_engine_recvapp_ack(&v->c.eng,take);
        if(received!=target) continue;
        if(target==9) {
            if(frame[0]!=255 || frame[1]!=0x5a || check49(frame,9)) return CM_HEADER;
            target=get16link(frame+2);
            if(target<9 || target==10 || target>SYN49_MAX) return CM_LENGTH;
            if(target>9) continue;
        }
        if(target>9 && check49(frame+9,target-9)) return CM_CHECKSUM;
        if(frame[4]&0x10) return CM_RESET;
        if(frame[4]==0xc0) {
            if(s->cmFrames || s->cmRepeat || target!=synLen) return CM_RETRY;
            for(U j=0;j<target;j++) if(syn[j]!=frame[j]) return CM_RETRY;
            B ack[9];
            header49(ack,9,0x40,peer);
            s->cmIO=tls46_send_all(v,ack,9);
            if(s->cmIO) return s->cmIO==9?CM_STOP:CM_IO;
            s->cmRepeat=1;
        } else {
            if(frame[4]!=0x40 || frame[6]!=SYN49_SEQ) return CM_SEQUENCE;
            if(target==9) {
                if(frame[7]) return CM_SESSION;
                s->cmAckOnly++;
            } else {
                if(frame[7]!=10) return CM_SESSION;
                if(frame[5]!=(B)(peer+1)) return CM_SEQUENCE;
                peer=frame[5];
                s->cmFrames++;
                U len=target-10;
                for(U i=0;i<len && total+i<6;i++) head[total+i]=frame[9+i];
                total+=len;
                s->cmBytes=total;
                if(total>=6) {
                    U size=get16link(head+2);
                    if(get16link(head)!=0x4040 || size<6) return CM_FRAMING;
                    s->cmLen=size;
                    if(size>CM50_LIMIT) return CM_BOUND;
                    if(total>=size) {
#ifdef V158
                        U type=get16link(head+4);
                        s->cmKind=classify50(type);
                        // Header category only. Never read or persist challenge contents.
                        s->cmRequest=type==0xaa00?1:type==0xaa02?2:0;
#else
                        s->cmKind=classify50(get16link(head+4));
#endif
                        return CM_OK;
                    }
                }
                if(s->cmFrames>=4) return CM_BOUND;
            }
        }
        if(++packets>=CM50_PACKETS) return CM_BOUND;
        received=0; target=9;
    }
}
