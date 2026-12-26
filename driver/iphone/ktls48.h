// 4.8: One USBMUX service TLS handshake while Lockdown is paused.
// 4.8 stops at TLS. 4.9 adds a single link exchange. The second work
// area and both TLS contexts belong to the same wiped, bounded allocation.
// svcResult: 1 verified + closed, 2 no SSL, 3 unsafe offer, 4 connect,
// 5 TLS, 6 wrong key, 7 TLS close, 8 stream close, 9 cancelled.
#ifdef ISYN49
#include "isyn49.h"
#ifdef CSM50
#ifndef V1AUTH59
#include "csm50.h"
#if defined(IDENT51) && !defined(V158)
#include "ident51.h"
#endif
#endif
#ifdef MFI55
#include "auth55.h"
#endif
#ifdef NEXT60
#include "post60.h"
#endif
#endif
#endif
static U ktls48(Pair46Work *w,U port) {
    Pair46Work *v=w+1;
    Mux46 *lock=&w->mux,*m=&v->mux;
    LinkState *s=lock->s;
    U start=GetTickCount(),rc=0,finish=0;
    // Borrow the USB parser including the tail of any split frame, but
    // give the service its own TCP sequence state and payload buffer.
    *m=*lock;
    m->remote=port; m->tcpIn=v->tcpIn;
    m->lockSeq=lock->seq; m->lockNext=lock->next;
    v->rootSk=w->rootSk; v->rootTa=w->rootTa; v->rootChain=w->rootChain;
#ifdef MFI55
    v->authReady=w->authReady; v->authErr=w->authErr; v->authCertLen=w->authCertLen;
    if(v->authReady) {
        memcpy(v->authCert,w->authCert,w->authCertLen);
        memcpy(v->authKey,w->authKey,32);
#ifdef NEXT670
        v->authP7bLen=w->authP7bLen;
        if(v->authP7bLen) memcpy(v->authP7b,w->authP7b,v->authP7bLen);
#endif
    }
#endif
    s->svcResult=4;
    rc=mux46_connect(m,P46_STEP_MS);
    if(rc) goto done;
    s->svcConnected=1;
    s->svcResult=5;
    if(!init_tls46(v)) { rc=12; goto done; }
    rc=tls46_handshake(v);
    if(rc) goto done;
    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(&v->c.eng,&sp);
    s->svcVersion=sp.version;
    s->svcSuite=sp.cipher_suite;
    wipe46(&sp,sizeof(sp));
    if(s->svcVersion!=BR_TLS12) { rc=12; goto done; }
    if(v->xc.pkey.key_type!=BR_KEYTYPE_RSA ||
       !key_eq46(&v->xc.pkey.key.rsa,&w->devPk)) {
        s->svcResult=6; rc=13; goto done;
    }
    s->svcPeer=1;
#ifdef ISYN49
    s->after.step=21;
    U synStart=GetTickCount();
    s->synResult=exchange49(v);
    s->synMs=GetTickCount()-synStart;
#ifdef CSM50
#ifdef V1AUTH59
    if(s->synResult==S49_OK && !*m->cleanup && !stopped16(s)) {
        s->after.step=22;
        U authStart=GetTickCount();
        s->pair.authResult=auth55(v);
        s->pair.authMs=GetTickCount()-authStart;
#ifdef NEXT60
        if(s->pair.authResult==A55_OK) {
            s->after.step=25;
            post60(v);
        }
#endif
    }
#else
    if(s->synResult==S49_OK && !*m->cleanup && !stopped16(s)) {
        s->after.step=22;
        U cmStart=GetTickCount();
        s->cmResult=receive50(v);
        s->cmMs=GetTickCount()-cmStart;
#if defined(IDENT51) && !defined(V158)
        if(s->cmResult==CM_OK && s->cmKind==1 && !*m->cleanup && !stopped16(s)) {
            s->after.step=23;
            U idStart=GetTickCount();
            U result=identify51(v);
            if(s->idFollow && result!=ID_ACCEPT && result!=ID_STOP) {
                // Preserve a validated acceptance even if the next frame fails.
                s->idFollow=6;
                result=ID_ACCEPT;
            }
            s->idResult=result;
            s->idMs=GetTickCount()-idStart;
#ifdef MFI55
            if(s->idResult==ID_ACCEPT && (s->idFollow==1 || s->idFollow==5)) {
                s->after.step=24;
                U aStart=GetTickCount();
                s->pair.authResult=auth55(v);
                s->pair.authMs=GetTickCount()-aStart;
            }
#endif
        }
#endif
    }
#endif
#endif
    s->after.step=20;
    if(*m->cleanup || stopped16(s) || s->query.io) {
        rc=stopped16(s)?9:2;
        s->svcResult=rc==9?9:7;
        goto done;
    }
#endif
    s->svcResult=7;
    rc=tls46_close(v);
    if(!rc) s->svcTlsClosed=1;
done:
    // The generic TLS helpers record BearSSL failures in the primary slot.
    // Lockdown was verified before entry. Keep its result independent.
    s->svcError=s->pair.tlsErr;
    s->pair.tlsErr=0;
    if(m->tcpOpen) {
        finish=(*m->cleanup || stopped16(s))?9:mux46_send_pkt(m,6,4,0,0);
        if(!finish) s->svcClosed=1;
        if(!rc && finish) { rc=finish; s->svcResult=8; }
        m->tcpOpen=0;
    }
    if(!rc && s->svcConnected && s->svcPeer && s->svcTlsClosed && s->svcClosed)
        s->svcResult=1;
    if(rc==9) s->svcResult=9;
    s->svcIO=rc;
    // No parser reset: unread bytes can include a late service FIN or ACK.
    lock->latePort=port;
    lock->mux=m->mux; lock->ack=m->ack;
    lock->rxPos=m->rxPos; lock->rxLen=m->rxLen;
    lock->have=m->have; lock->need=m->need;
    s->svcMs=GetTickCount()-start;
    // An ordinary service rejection must not strand the parent session.
    // A failed transfer, cancellation or lost frame boundary is terminal.
    if(*lock->cleanup || s->query.io || stopped16(s) || m->have>=P46_FRAME_MAX ||
       m->need<16 || m->need>P46_FRAME_MAX) return 1;
    return 0;
}
