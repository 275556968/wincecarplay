// 5.5: iAP2 MFi authentication exchange following DiPlay's
// Iap2MfiAuthenticationClient (AA00 -> AA01, AA02 -> AA03, then AA05/AA04).
// The certificate and P-256 private key come from Pair46Pre, loaded by the
// user-mode helper; identity file pair is loaded from mfi-identity.
#pragma once
#include "mfi55.h"

enum {
    A55_OK=1, A55_REJECT=2, A55_CERTSENT=3, A55_TIMEOUT=4, A55_FORMAT=5,
    A55_IO=6, A55_STOP=7, A55_NOCERT=8, A55_SIGN=9
};

static U send55_msg(Pair46Work *v,U kind,const B *data,U len) {
    LinkState *s=v->mux.s;
    if(len>sizeof(v->body)-20) return 4;
    B *f=v->body,*m=f+9;
    put16link(m,0x4040);
    put16link(m+2,10+len); // 6-byte CSM header + 4-byte TLV header + payload
    put16link(m+4,kind);
    put16link(m+6,4+len);
    put16link(m+8,0);
    if(len) memcpy(m+10,data,len);
    U mlen=10+len;
    m[mlen]=check49(m,mlen);
    U flen=9+mlen+1;
    v->authTxSeq=(B)(v->authTxSeq+1);
    header49(f,flen,0x40,v->authPeer);
    f[5]=v->authTxSeq; f[7]=10; f[8]=check49(f,8);
    U rc=tls46_send_all(v,f,flen);
    if(rc) {
        s->pair.authIo=rc;
        return rc==9?A55_STOP:A55_IO;
    }
    s->pair.authTurns++;
    return 0;
}

static U auth_process55(Pair46Work *v) {
    LinkState *s=v->mux.s;
    for(;;) {
        if(v->authMsgLen<6) return 0;
        U total=get16link(v->authMsg+2);
        if(get16link(v->authMsg)!=0x4040 || total<6 || total>AUTH55_MSG_MAX) return A55_FORMAT;
        if(v->authMsgLen<total) return 0;
        U type=get16link(v->authMsg+4);
        if(type==0xaa00) {
            U rc=send55_msg(v,0xaa01,v->authCert,v->authCertLen);
            if(rc) return rc;
            s->pair.authCert=v->authCertLen;
        } else if(type==0xaa02) {
            if(total<10) return A55_FORMAT;
            const B *p=v->authMsg+6,*end=v->authMsg+total,*chal=0;
            U clen=0,seen=0;
            while(p<end) {
                if((U)(end-p)<4) return A55_FORMAT;
                U n=get16link(p),tag=get16link(p+2);
                if(n<4 || n>(U)(end-p)) return A55_FORMAT;
                if(tag==0) {
                    if(seen) return A55_FORMAT;
                    seen=1; chal=p+4; clen=n-4;
                }
                p+=n;
            }
            if(!seen || !clen || clen>128) return A55_FORMAT;
            s->pair.authChallenge=clen;
            if(clen!=32) return A55_FORMAT;
            B sig[64];
            if(!mfi55_sign(v->authKey,chal,clen,sig)) {
                wipe46(sig,sizeof(sig));
                return A55_SIGN;
            }
            U rc=send55_msg(v,0xaa03,sig,sizeof(sig));
            wipe46(sig,sizeof(sig));
            if(rc) return rc;
            s->pair.authSignature=64;
        } else if(type==0xaa04) {
            return A55_REJECT;
        } else if(type==0xaa05) {
#ifdef NEXT60
            U left=v->authMsgLen-total;
            if(left) memmove(v->authMsg,v->authMsg+total,left);
            v->authMsgLen=left;
#endif
            return A55_OK;
        } else {
            return A55_FORMAT;
        }
        U left=v->authMsgLen-total;
        if(left) memmove(v->authMsg,v->authMsg+total,left);
        v->authMsgLen=left;
    }
}

static U auth55(Pair46Work *v) {
    LinkState *s=v->mux.s;
    U start=GetTickCount();
    if(!v->authReady) {
        s->pair.authErr=v->authErr;
        return A55_NOCERT;
    }
    if(v->authPendLen>AUTH55_MSG_MAX || v->authPendLen>sizeof(v->authPend)) return A55_FORMAT;
    v->authMsgLen=v->authPendLen;
    if(v->authPendLen) memcpy(v->authMsg,v->authPend,v->authPendLen);
    v->authPendLen=0;
    v->authLinkLen=0;
    v->authLinkNeed=0;
    for(;;) {
        if(stopped16(s)) return A55_STOP;
        U result=auth_process55(v);
        if(result) return result;
        if(GetTickCount()-start>=AUTH55_WAIT_MS)
            return s->pair.authCert?A55_CERTSENT:A55_TIMEOUT;
        U st=br_ssl_engine_current_state(&v->c.eng);
        if(!(st&BR_SSL_RECVAPP)) {
            if(st&BR_SSL_CLOSED) return A55_IO;
            U rc=tls46_pump(v,start,AUTH55_WAIT_MS);
            if(!rc || rc==1) continue;
            s->pair.authIo=rc;
            return rc==9?A55_STOP:rc==3?(s->pair.authCert?A55_CERTSENT:A55_TIMEOUT):A55_IO;
        }
        size_t n=0;
        B *src=br_ssl_engine_recvapp_buf(&v->c.eng,&n);
        if(!src || !n) return A55_IO;
        U need=v->authLinkNeed?v->authLinkNeed:9;
        U take=need-v->authLinkLen;
        if(n<take) take=(U)n;
        memcpy(v->authLink+v->authLinkLen,src,take);
        v->authLinkLen+=take;
        br_ssl_engine_recvapp_ack(&v->c.eng,take);
        if(v->authLinkLen<need) continue;
        if(!v->authLinkNeed) {
            if(v->authLink[0]!=0xff || v->authLink[1]!=0x5a || check49(v->authLink,9)) return A55_FORMAT;
            U target=get16link(v->authLink+2);
            if(target<9 || target>AUTH55_LINK_MAX || (v->authLink[4]&0x10)) return A55_FORMAT;
            if(target==9) {
                if(v->authLink[4]!=0x40) return A55_FORMAT;
                v->authLinkLen=0;
                continue;
            }
            v->authLinkNeed=target;
            continue;
        }
        if(check49(v->authLink+9,v->authLinkNeed-9)) return A55_FORMAT;
        U flags=v->authLink[4];
        if(flags!=0x40 || v->authLink[7]!=10) return A55_FORMAT;
        if(v->authLink[5]!=v->authRxSeq) return A55_FORMAT;
        v->authPeer=v->authLink[5];
        v->authRxSeq=(B)(v->authRxSeq+1);
        U payLen=v->authLinkNeed-10;
        if(v->authMsgLen+payLen>AUTH55_MSG_MAX) return A55_FORMAT;
        if(payLen) memcpy(v->authMsg+v->authMsgLen,v->authLink+9,payLen);
        v->authMsgLen+=payLen;
        v->authLinkLen=0;
        v->authLinkNeed=0;
    }
}
