// 6.37: run the 6.29 iAP2 control session on interface 1 while feeding
// interface 5 NCM to lwIP. The control mux is owned by pair46; this code only
// borrows the interface 5 NCM data path and restores it before returning.
#pragma once

extern int boot(U,const B*);
extern int pump633(const void*,U,U,U,U);
extern unsigned stats633(U);
#ifdef NEXT653
/* Two one-shot readings: work before first reply and first OUT submit. */
unsigned wall653(void){return GetTickCount();}
#endif
#ifdef NEXT651
extern void pair651_set_mfi(const B*,U,const B*);
extern void pair651_clear_mfi(void);
#endif
#ifdef NEXT680
#include "../../net633/vid680_ring.h"
extern void vid680_set_ring(void*);
extern void pair680_set_seed(U);
extern void port680_reset_ctrl(void);
extern U port680_should_recover(U);
extern void port680_note_recover_start(void);
extern U port680_busy(void);
#ifdef NEXT683
#include "../../net633/aud683_ring.h"
extern void aud683_set_ring(void*);
#endif
#elif defined(NEXT679)
#include "../../net633/vid679_ring.h"
extern void vid679_set_ring(void*);
#endif
#ifdef NEXT640
extern unsigned verify_ready640(const B*);
enum {
    T640_BOOT=1u<<0,T640_READY=1u<<1,T640_START=1u<<2,T640_STARTDONE=1u<<3,
    T640_PUMP=1u<<4,T640_IN=1u<<5,T640_RX=1u<<6,T640_OUTFULL=1u<<7,
    T640_NSFULL=1u<<8,T640_FRNS=1u<<9,T640_NASEEN=1u<<10,T640_NAMATCH=1u<<11,
    T640_SYN=1u<<12,T640_SAFULL=1u<<13,T640_ACCEPT=1u<<14,T640_DATA=1u<<15,
    T640_CLOSED=1u<<16,T640_FIRSTMSG=1u<<17,T640_IDMSG=1u<<18
};
static void t640_mark(Timing640Stat *t,U bit,volatile U *when,U now) {
    if(!(t->flags&bit)) { t->flags|=bit; *when=now-t->origin; }
}
#ifdef NEXT668
/* One compact startup-state snapshot whenever a 0x4301 is attempted. */
static void start668_record(Timing640Stat *t,U t0,U reason,U rc) {
    Trace668 *d=&t->trace668;
    U i=d->count;
    if(i>=SNAP668) { d->lost++; return; }
    d->at[i]=t0-t->origin;
    d->reason[i]=reason;
    d->rc[i]=rc;
    d->ready[i]=verify_ready640((const B*)"fe80::2");
    d->netState[i]=stats633(7);
    d->ndState[i]=stats633(83);
    d->ndSeen[i]=stats633(84);
    d->ndQueued[i]=stats633(86);
    d->phone[i]=stats633(79);
    d->rxBlocks[i]=stats633(9);
    d->frIPv6[i]=stats633(23);
    d->frTCP[i]=stats633(25);
    d->syn[i]=stats633(17);
    d->accepted[i]=stats633(0);
    d->bytes[i]=stats633(1);
    d->queued[i]=stats633(65);
    d->submitted[i]=stats633(66);
    d->full[i]=stats633(67);
    d->nsFull[i]=stats633(77);
    d->naFull[i]=stats633(78);
    d->failures[i]=stats633(3);
    d->inPending[i]=stats633(92);
    d->pollMsg[i]=t->pollMsg;
    d->pollTimeout[i]=t->pollTimeout;
    d->pollError[i]=t->pollError;
    d->lastCtrlMs[i]=d->lastCtrlAt;
    d->count=i+1;
}
static void nd668_sample(Timing640Stat *t,U now) {
    Trace668 *d=&t->trace668;
    U st=stats633(83);
    if(st==d->ndLast) return;
    if(d->ndCount>=ND668) { d->ndLost++; d->ndLast=st; return; }
    U i=d->ndCount++;
    d->ndAt[i]=now-t->origin;
    d->ndStateHist[i]=st;
    d->ndQueuedHist[i]=stats633(86);
    d->ndLast=st;
}
#endif
/* Sample only after pump633 has processed a transfer. Time is local tick count. */
static void t640_sample(Timing640Stat *t,U now) {
    if(t->pumpCalls) {
        U gap=now-t->lastPump;
        if(gap>t->maxGap) t->maxGap=gap;
    }
    t->lastPump=now; t->pumpCalls++;
    t640_mark(t,T640_PUMP,&t->pumpMs,now);
    if(stats633(82)) t640_mark(t,T640_IN,&t->inMs,now);
    if(stats633(23)) t640_mark(t,T640_RX,&t->rxMs,now);
    if(stats633(67)) t640_mark(t,T640_OUTFULL,&t->outFullMs,now);
    if(stats633(77)) t640_mark(t,T640_NSFULL,&t->nsMs,now);
    if(stats633(31)) t640_mark(t,T640_FRNS,&t->frNsMs,now);
    if(stats633(32)) t640_mark(t,T640_NASEEN,&t->naSeenMs,now);
    if(stats633(81)) t640_mark(t,T640_NAMATCH,&t->naMatchMs,now);
    if(stats633(17)) t640_mark(t,T640_SYN,&t->synMs,now);
    if(stats633(76)) t640_mark(t,T640_SAFULL,&t->saMs,now);
    if(stats633(0)) t640_mark(t,T640_ACCEPT,&t->acceptedMs,now);
    if(stats633(1)) t640_mark(t,T640_DATA,&t->dataMs,now);
    if(stats633(2)) t640_mark(t,T640_CLOSED,&t->closedMs,now);
#ifdef NEXT645
    {
        U armed=stats633(92)!=0;
        if(t->schedLastCheck) {
            U dt=now-t->schedLastCheck;
            if(t->schedWasArmed) t->schedInArmedMs+=dt;
            else {
                U gap=now-t->schedNoInSince;
                if(gap>t->schedMaxNoInMs) t->schedMaxNoInMs=gap;
            }
        }
        if(!armed && (t->schedWasArmed || !t->schedLastCheck)) t->schedNoInSince=now;
        t->schedWasArmed=armed; t->schedLastCheck=now;
    }
#endif
#ifdef NEXT648
    {
        U rb=stats633(9);
        if(rb!=t->n648LastRxBlocks) { t->n648LastRxBlocks=rb; t->n648LastRxMs=now-t->origin; }
    }
#endif
#ifdef NEXT668
    nd668_sample(t,now);
#endif
}
static void t640_control(Timing640Stat *t,U now,U status,U kind,U len) {
#ifdef NEXT666
    /* Reuse the existing poll-completion timestamp, including errors/timeouts. */
    poll666(&t->trace666,now-t->origin,status,kind,len);
#endif
#ifdef NEXT668
    if(status==P60_MSG) t->trace668.lastCtrlAt=now-t->origin;
#endif
    t->poll++;
    if(status==P60_MSG) {
        t->pollMsg++;
        if(t->pollStored<4) {
            U i=t->pollStored++;
            t->ctlMs[i]=now-t->origin; t->ctlKind[i]=kind; t->ctlLen[i]=len;
        } else t->pollMore++;
    } else if(status==P60_TIMEOUT) t->pollTimeout++;
    else t->pollError++;
}
#ifdef NEXT645
typedef struct {
    const Host19 *f;
    U in,out;
    Timing640Stat *tm;
    Snapshot *snap;
    U *cleanup;
    int lrc;
} Service645Ctx;
#ifndef NEXT673
static void service645_step(void *arg) {
    Service645Ctx *c=(Service645Ctx*)arg;
    if(!c || (c->lrc!=0 && c->lrc!=1)) return;
    if(*c->cleanup || stop19(c->snap)) return;
    U t=GetTickCount();
    int rc=pump633((const void*)c->f,c->in,c->out,t,0);
    c->lrc=rc;
    t640_sample(c->tm,t);
    c->tm->schedServiced++;
}
#endif
#endif
#endif

static U desc637(const Host19 *f,U h,Snapshot *s,U *cleanup,B type,B idx,U lang,B *buf,U len,U *got) {
    if(!f->descriptor) return 5;
    if(stop19(s) || *cleanup) return 9;
    U flags=0x180;
    if(type==3) flags|=0x200;
    U t=f->descriptor(h,0,0,flags,type,idx,lang,(W)len,buf);
    if(!t) return 5;
    Rx22 io; io.usb=io.os=0; U n=0;
    U rc=wait22(f,t,s,&io,cleanup,5,&n);
    if(got) *got=n;
    return rc;
}

#ifdef NEXT646
static U ncm646_ctrl(const Host19 *f,U h,Snapshot *s,U *cleanup,B *scratch,
                     B req,W val,W idx,const B *payload,W len) {
    if(!f->vendor || stop19(s) || *cleanup) return stop19(s)?9:5;
    B *setup=scratch;
    setup[0]=0x21; setup[1]=req;
    setup[2]=(B)(val&0xff); setup[3]=(B)(val>>8);
    setup[4]=(B)(idx&0xff); setup[5]=(B)(idx>>8);
    setup[6]=(B)(len&0xff); setup[7]=(B)(len>>8);
    B *data=0;
    if(len && payload) {
        data=scratch+16;
        memcpy(data,payload,len);
    }
    U t=f->vendor(h,0,0,0x100,setup,data,0);
    if(!t) return 5;
    U start=GetTickCount(),rc=0,count=0,error=0;
    for(U i=0;!f->complete(t);i++) {
        if(stop19(s) || i>=100 || GetTickCount()-start>=500) {
            rc=stop19(s)?9:6;
            if(!f->abort(t,0)) *cleanup|=1;
            break;
        }
        Sleep(5);
    }
    if(!rc) {
        if(!f->status(t,&count,&error) || error) rc=7;
        else if(count!=len) rc=8;
    }
    if(!f->release(t)) { *cleanup|=2; if(!rc) rc=11; }
    return rc;
}
static void ncm646_setup(const Host19 *f,U h,Snapshot *s,U *cleanup,B *scratch,
                         Timing640Stat *tm,W ctrlIf) {
#ifdef NEXT673
    /* Match nbt-android-auto cp_usb.c: SET_NTB_FORMAT(16-bit) + 4-byte SET_NTB_INPUT_SIZE(16384) once before alt=1. */
    (void)ncm646_ctrl(f,h,s,cleanup,scratch,0x84,0x0000,ctrlIf,0,0);
    if(*cleanup || stop19(s)) return;
#ifdef NEXT683
    U ntbSz683 = 16384u;
    {
        U vm=CreateFileMappingW(0xffffffff,0,4,0,sizeof(VidRing680),VID680_MAP);
        VidRing680 *vr=vm?(VidRing680*)MapViewOfFile(vm,2,0,0,sizeof(VidRing680)):0;
        if(vr && vr->magic==VID680_MAGIC && vr->cfg683.usbReadSize==8192u) ntbSz683=8192u;
        if(vr) UnmapViewOfFile(vr);
        if(vm) CloseHandle(vm);
    }
    const B ntbIn[4]={(B)(ntbSz683&0xffu),(B)((ntbSz683>>8)&0xffu),0x00,0x00};
#else
    static const B ntbIn[4]={0x00,0x40,0x00,0x00};
#endif
    tm->ncm646SetInputTry++;
    U rc1=ncm646_ctrl(f,h,s,cleanup,scratch,0x86,0x0000,ctrlIf,ntbIn,4);
#else
    static const B ntbIn[8]={0xFC,0x7F,0x00,0x00,0x00,0x00,0x00,0x00};
    tm->ncm646SetInputTry++;
    U rc1=ncm646_ctrl(f,h,s,cleanup,scratch,0x86,0x0000,ctrlIf,ntbIn,8);
#endif
    if(!rc1) tm->ncm646SetInputOk++;
    else if(!tm->ncm646SetInputErr) tm->ncm646SetInputErr=rc1;
    if(*cleanup || stop19(s)) return;
    tm->ncm646SetFilterTry++;
    U rc2=ncm646_ctrl(f,h,s,cleanup,scratch,0x43,0x000E,ctrlIf,0,0);
    if(!rc2) tm->ncm646SetFilterOk++;
    else if(!tm->ncm646SetFilterErr) tm->ncm646SetFilterErr=rc2;
}
static U ncm646_poll_int(const Host19 *f,U intPipe,U *intT,U intMax,B *intBuf,
                         Snapshot *s,U *cleanup,Timing640Stat *tm,U now) {
    if(!intPipe || !f->intr) return 0;
    U linkUp=0;
    if(*intT) {
        if(!f->complete(*intT)) return 0;
        U count=0,error=0;
        U ok=f->status(*intT,&count,&error);
        if(!f->release(*intT)) *cleanup|=2;
        *intT=0;
        if(ok && !error && count>=8 && intBuf[0]==0xA1) {
            tm->ncm646IntEvents++;
            if(intBuf[1]==0x00) {
                W val=(W)intBuf[2]|((W)intBuf[3]<<8);
                if(val) {
                    tm->ncm646LinkUp++;
                    if(!tm->ncm646LinkUpMs) tm->ncm646LinkUpMs=now-tm->origin;
                    linkUp=1;
                }
            } else if(intBuf[1]==0x2A) {
                tm->ncm646SpeedEvents++;
            }
        }
    }
    if(!*intT && !*cleanup && !stop19(s)) {
        U t=f->intr(intPipe,0,0,0x380,intMax,intBuf,0);
        if(t) { *intT=t; tm->ncm646IntSubmits++; }
    }
    return linkUp;
}
#endif

static U mac637(const Host19 *f,U h,Snapshot *s,U *cleanup,B *buf,B *mac
#ifdef NEXT646
                ,B *intEp
#endif
               ) {
    for(U i=0;i<8;i++) {
        U n=0;
        U rc=desc637(f,h,s,cleanup,2,(B)i,0,buf,9,&n);
        if(rc) return 2;
        if(n!=9 || buf[0]!=9 || buf[1]!=2) return 2;
#ifdef NEXT644
        if(buf[5]!=6) continue;
#else
        if(buf[5]!=5) continue;
#endif
        U len=(U)buf[2]|((U)buf[3]<<8);
        if(len<9 || len>512) return 3;
        rc=desc637(f,h,s,cleanup,2,(B)i,0,buf,len,&n);
        if(rc || n!=len) return 2;
        U cur=0,idx=0;
        for(U pos=0;pos<len;) {
            U dl=buf[pos],dt=buf[pos+1];
            if(dl<2 || pos+dl>len) return 3;
            if(dt==4 && dl>=9) cur=buf[pos+2];
#ifdef NEXT644
            else if(dt==0x24 && cur==3 && dl>=4 && buf[pos+2]==0x0f) idx=buf[pos+3];
#ifdef NEXT646
            else if(dt==5 && cur==3 && dl>=7 && (buf[pos+2]&0x80) && (buf[pos+3]&3)==3) {
                if(intEp) memcpy(intEp,buf+pos,7);
            }
#endif
#else
            else if(dt==0x24 && cur==4 && dl>=4 && buf[pos+2]==0x0f) idx=buf[pos+3];
#endif
            pos+=dl;
        }
        if(!idx) return 4;
        rc=desc637(f,h,s,cleanup,3,(B)idx,0x0409,buf,256,&n);
        if(rc || n<4 || n>256 || buf[0]<4 || buf[0]>n || buf[1]!=3 || (buf[0]&1)) return 5;
        U sl=buf[0]; char hx[12]; U hn=0;
        for(U p=2;p+1<sl;p+=2) {
            if(buf[p+1]) return 6;
            B ch=buf[p];
            if(ch==':' || ch=='-') continue;
            if(hn==12) return 6;
            if((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')||(ch>='A'&&ch<='F')) hx[hn++]=(char)ch;
            else return 6;
        }
        if(hn!=12) return 6;
        B parsed[6]; U any=0;
        for(U j=0;j<6;j++) {
            B a=hx[j*2],b=hx[j*2+1];
            U va=(a<='9')?(a-'0'):((a|32)-'a'+10);
            U vb=(b<='9')?(b-'0'):((b|32)-'a'+10);
            parsed[j]=(B)((va<<4)|vb);
            any|=parsed[j];
        }
        if(!any || (parsed[0]&1)) return 6;
        memcpy(mac,parsed,6);
        return 1;
    }
    return 4;
}

static void post637_run(Pair46Work *v) {
    LinkState *s=v->mux.s;
    Snapshot *snap=&s->after;
    const Host19 *f=v->mux.a;
    U *cleanup=v->mux.cleanup,h=host65;
    Pair46Stat *p=&s->pair;
    B *scratch=v->mux.b+12288;
    B mac[6];
    p->lwMacState=0; p->lwSyn7000=0; p->lwAccepted=0; p->lwBytes=0;
    p->lwClosed=0; p->lwErrors=0; p->lwRxBlocks=0; p->lwStartRetry=0;
    p->lwStage=0; p->lwErr=0; p->lwMs=0; p->lwReserved=0;
    p->lwRxPad=p->lwRxMulti=p->lwMaxFrame=p->lwTail=p->lwTailNZ=p->lwFeedErr=p->lwTx=0;
    p->lwTailSamples=p->lwTailZero=p->lwTailPrint=p->lwTailNonAscii=p->lwTailRunZero=0;
    p->lwFrIPv6=p->lwFrUDP=p->lwFrTCP=p->lwFrICMP6=p->lwFrOther=p->lwFrNonIP=0;
    p->lwFrMDNS=p->lwFrMLD=p->lwFrNS=p->lwFrNA=p->lwFrRA=p->lwFrRS=0;
    p->lwMdQuery=p->lwMdReply=p->lwMdQAirplay=p->lwMdQRaop=p->lwMdQSvc=p->lwMdQOther=p->lwMdOther=0;
    p->lwMdOLabLen=p->lwMdOLabCnt=p->lwMdOUnderscore=p->lwMdOAlpha=p->lwMdOOtherChar=0;
    p->lwFrOtherNHHop=p->lwFrOtherNHOpt=p->lwFrOtherNHFrag=p->lwFrOtherNHOther=p->lwFrOtherNHLast=0;
    p->lwFrExtWalked=p->lwFrExtUDP=p->lwFrExtTCP=p->lwFrExtICMP6=p->lwFrExtOther=p->lwFrExtBad=0;
    p->lwMdQCompanion=p->lwMdQCtrl=p->lwMdQCarplay=p->lwMdQRemoted=p->lwMdQMobdev=0;
    p->lwClQuery=p->lwClReply=0;
    p->lwQueued=p->lwSubmitted=p->lwFull=p->lwShortWrite=p->lwWriteError=p->lwCancelled=0;
    p->lwNonFirst=p->lwFragHead=p->lwUnclassified=p->lwOtherAddr=p->lwOtherPort=0;
    p->lwSaFull=p->lwNsFull=p->lwNaFull=0;
    p->lwPhoneSeen=p->lwNsSent=p->lwNaMatch=0;
#ifdef NEXT641
    p->ncmLinkReadyMs=p->ncmFirstStartMs=p->ncmStartCount=0;
    p->ncmStartAgainMs=p->ncmFirstNsMs=p->ncmFirstPeerNaMs=0;
    p->ncmFirstSynMs=p->ncmFirstSynPort=0;
#endif
    if(!h || !f->getAlt || !f->setAlt || !f->open || !f->close || !f->bulk) {
        p->lwErr=14; return;
    }
    p->lwStage=1;
#ifdef NEXT646
    B intEp[7]={7,5,0x87,3,16,0,8};
    U mrc=mac637(f,h,snap,cleanup,scratch,mac,intEp);
#else
    U mrc=mac637(f,h,snap,cleanup,scratch,mac);
#endif
    p->lwMacState=mrc;
    if(mrc!=1) { p->lwErr=20; return; }
    memcpy(ncmHostMac,mac,6);

    Rx22 io; io.usb=io.os=0;
    U alt5=0;
#ifdef NEXT688
    U disconnected688=0u;
#endif
#ifdef NEXT644
    const U dataIf=4;
#else
    const U dataIf=5;
#endif
    U rc=alt22(f,h,snap,&io,cleanup,dataIf,scratch,1);
    if(rc || *cleanup || stop19(snap)) { p->lwErr=rc?rc:9; goto done; }
#ifdef NEXT646
    ncm646_setup(f,h,snap,cleanup,scratch,&s->timing640,3);
    if(*cleanup || stop19(snap)) { p->lwErr=9; goto done; }
#endif
    rc=alt22(f,h,snap,&io,cleanup,dataIf,scratch,2);
    if(!rc) alt5=1;
    if(rc || *cleanup || stop19(snap)) { p->lwErr=rc?rc:9; goto done; }
    rc=alt22(f,h,snap,&io,cleanup,dataIf,scratch,3);
    if(rc || *cleanup || stop19(snap)) { p->lwErr=rc?rc:9; goto done; }
#if defined(NEXT646) && !defined(NEXT673)
    ncm646_setup(f,h,snap,cleanup,scratch,&s->timing640,3);
    if(*cleanup || stop19(snap)) { p->lwErr=9; goto done; }
#endif
    p->lwStage=2;
    static const B in5[7]={7,5,0x88,2,0,2,0};
    static const B out5[7]={7,5,0x06,2,0,2,0};
    U in=f->open(h,in5);
    if(!in) { p->lwErr=12; goto done; }
    U out=f->open(h,out5);
    if(!out) { p->lwErr=12; f->close(in); goto done; }
#ifdef NEXT680
    pair680_set_seed(GetTickCount());
#endif
    if(boot(dataIf,mac)) { p->lwErr=17; f->close(out); f->close(in); goto done; }
#ifdef NEXT670
    if(v->authP7bLen>0) pair651_set_mfi(v->authP7b,v->authP7bLen,v->authKey);
    else pair651_set_mfi(v->authCert,v->authCertLen,v->authKey);
#elif defined(NEXT651)
    pair651_set_mfi(v->authCert,v->authCertLen,v->authKey);
#endif
#ifdef NEXT680
    U vidMap680=CreateFileMappingW(0xffffffff,0,4,0,sizeof(VidRing680),VID680_MAP);
    VidRing680 *vidRing680=vidMap680?(VidRing680*)MapViewOfFile(vidMap680,2,0,0,sizeof(VidRing680)):0;
    if(vidRing680 && vidRing680->magic==VID680_MAGIC) vid680_set_ring(vidRing680);
    else vid680_set_ring(0);
#ifdef NEXT683
    U audMap683=CreateFileMappingW(0xffffffff,0,4,0,sizeof(AudRing683),AUD683_MAP);
    AudRing683 *audRing683=audMap683?(AudRing683*)MapViewOfFile(audMap683,2,0,0,sizeof(AudRing683)):0;
    if(audRing683 && audRing683->magic==AUD683_MAGIC) aud683_set_ring(audRing683);
    else aud683_set_ring(0);
#endif
#elif defined(NEXT679)
    U vidMap679=CreateFileMappingW(0xffffffff,0,4,0,sizeof(VidRing679),VID679_MAP);
    VidRing679 *vidRing679=vidMap679?(VidRing679*)MapViewOfFile(vidMap679,2,0,0,sizeof(VidRing679)):0;
    if(vidRing679 && vidRing679->magic==VID679_MAGIC) vid679_set_ring(vidRing679);
    else vid679_set_ring(0);
#endif
    p->lwStage=3;
#ifdef NEXT640
    Timing640Stat *tm=&s->timing640;
    t640_mark(tm,T640_BOOT,&tm->bootMs,GetTickCount());
#ifdef NEXT647
    tm->ready=verify_ready640((const B*)"fe80::2");
    t640_mark(tm,T640_READY,&tm->readyMs,GetTickCount());
#else
    { B advance[48]; post637_ipv6str(advance,ncmHostMac);
      tm->ready=verify_ready640(advance);
      t640_mark(tm,T640_READY,&tm->readyMs,GetTickCount()); }
#endif
#endif
#ifdef NEXT646
    U intPipe=f->intr?f->open(h,intEp):0;
    tm->ncm646IntOpen=intPipe!=0;
    U intMax=(U)intEp[4]|((U)intEp[5]<<8);
    if(intMax<8) intMax=16;
    if(intMax>64) intMax=64;
    B *intBuf=scratch+128;
    U intT=0;
    ncm646_poll_int(f,intPipe,&intT,intMax,intBuf,snap,cleanup,tm,GetTickCount());
#endif

#if defined(NEXT641) || defined(NEXT642)
    U flowStart=GetTickCount();
    U begin=flowStart,lastPoll=begin;
    U readyAt=flowStart,firstRxAt=0,firstStartAt=0;
    U sentOnce=0,peerRetryDone=0,timer1Done=0,timer2Done=0;
#ifdef NEXT680
    U lastRecoverAt=0,recoverCount=0;
#endif
#ifdef NEXT646
    U lastNcmRetry=flowStart,ncmRetries=0;
#endif
#ifdef NEXT642
    U lastNsProbe=0,firstNaAt=0,naRetryDone=0;
#else
    U lastNsProbe=0,lastPeerNa=0;
#endif
#ifdef NEXT673
    v->mux.persistIn=1;
#endif
#ifdef NEXT683
    U perm683=(vidRing680 && vidRing680->magic==VID680_MAGIC)?vidRing680->cfg683.permanentMode:0u;
#endif
    for(;;) {
        U now=GetTickCount();
#ifdef NEXT688
        if(usb688_is_closed(h)) {
            snap->mode.stop=1;
            if(vidRing680) vidRing680->stop_flag=1u;
            disconnected688=1u;
            break;
        }
#endif
#ifdef NEXT683
        if(*cleanup || stop19(snap) || (vidRing680 && vidRing680->stop_flag) ||
           (!perm683 && now-begin>=120000u)) break;
#else
        if(*cleanup || stop19(snap) || now-begin>=
#ifdef NEXT680
            120000
#elif defined(NEXT677)
            90000
#elif defined(NEXT658)
            60000
#elif defined(NEXT642)
            45000
#else
            35000
#endif
            ) break;
#endif
        int lrc=pump633((const void*)f,in,out,now,0);
        t640_sample(tm,now);
        if(lrc==2) break;
        if(lrc<0) {
#ifdef NEXT688
            disconnected688=1u;
#endif
            p->lwErr=(U)(-lrc); break;
        }
#ifdef NEXT646
#ifdef NEXT673
        (void)lastNcmRetry; (void)ncmRetries;
        (void)ncm646_poll_int(f,intPipe,&intT,intMax,intBuf,snap,cleanup,tm,now);
#else
        if(ncm646_poll_int(f,intPipe,&intT,intMax,intBuf,snap,cleanup,tm,now)) {
            ncm646_setup(f,h,snap,cleanup,scratch,tm,3);
            tm->ncm646Restate++;
        } else if(sentOnce && !tm->ncm646LinkUp && !stats633(23) && ncmRetries<15 && now-lastNcmRetry>=2000) {
            ncm646_setup(f,h,snap,cleanup,scratch,tm,3);
            lastNcmRetry=now; ncmRetries++;
        }
#endif
#endif
        U rel=now-tm->origin;
        if(!firstRxAt && stats633(23)) {
            firstRxAt=now;
            p->ncmLinkReadyMs=rel;
        }
        if(!lastNsProbe && stats633(77)>stats633(80)) {
            lastNsProbe=1;
            p->ncmFirstNsMs=rel;
        }
#ifdef NEXT642
        if(!firstNaAt && stats633(81)) {
            firstNaAt=now;
            p->ncmFirstPeerNaMs=rel;
        }
#else
        if(!lastPeerNa && stats633(81)) {
            lastPeerNa=1;
            p->ncmFirstPeerNaMs=rel;
        }
#endif
        if(!sentOnce && !firstStartAt) {
#ifdef NEXT645
            // 6.45 arm-service-50: arm an IN transfer before first 0x4301, with 1 s fallback.
            U peerWait=stats633(92)!=0;
            U fallback=now-readyAt>=1000;
#elif defined(NEXT644)
            // Config 6 brings up iPhone NCM only after 0x4301; send immediately once boot+ready.
            U peerWait=1,fallback=1;
            (void)readyAt;
#else
            U peerWait=firstRxAt && now-firstRxAt>=500;
            U fallback=now-readyAt>=1000;
#endif
            if(peerWait || fallback) {
                U t0=GetTickCount(),csmLen=0;
#ifdef NEXT645
                tm->schedArmedAtStart=stats633(92)!=0;
#endif
                t640_mark(tm,T640_START,&tm->startAtMs,t0);
                U src=post64_start_session(v,&csmLen);
#ifdef NEXT668
                start668_record(tm,t0,peerWait?START666_ARMED:START666_FALLBACK,src);
#endif
                if(!src) { p->startResult=1; p->startLen=csmLen; p->startIO=0; sentOnce=1; }
                else { p->startResult=src==4?2:3; p->startIO=src; }
                p->startMs=GetTickCount()-t0;
                t640_mark(tm,T640_STARTDONE,&tm->startDoneMs,GetTickCount());
                firstStartAt=GetTickCount();
                p->ncmFirstStartMs=t0-tm->origin;
                p->ncmStartCount=1;
#ifdef NEXT666
                send666(&tm->trace666,t0-tm->origin,
                        peerWait?START666_ARMED:START666_FALLBACK,src);
#endif
            }
#ifdef NEXT659
        } else if(sentOnce && p->startResult==1 && !stats633(17) && p->lwStartRetry<2) {
            (void)peerRetryDone; (void)naRetryDone;
            U why=0;
            if(!timer1Done && now-firstStartAt>=6000) why=2;
            else if(!timer2Done && now-firstStartAt>=15000) why=3;
            if(why) {
                U t0=GetTickCount(),csmLen=0;
                U src=post64_start_session(v,&csmLen);
#ifdef NEXT668
                start668_record(tm,t0,why==2?START666_6S:START666_15S,src);
#endif
                if(!src) {
                    p->lwStartRetry++; p->startLen=csmLen;
                    p->ncmStartAgainMs=t0-tm->origin;
                    p->ncmStartCount=1+p->lwStartRetry;
                } else p->startIO=src;
#ifdef NEXT666
                send666(&tm->trace666,t0-tm->origin,
                        why==2?START666_6S:START666_15S,src);
#endif
                if(why==2) timer1Done=1;
                else timer2Done=1;
            }
#ifdef NEXT680
        } else if(sentOnce && p->startResult==1 && stats633(17)>0 &&
                  recoverCount<2 && p->lwStartRetry<3 &&
                  now-firstStartAt>=12000 &&
                  (!lastRecoverAt || now-lastRecoverAt>=15000) &&
                  port680_should_recover(now)) {
            port680_reset_ctrl();
            U t0=GetTickCount(),csmLen=0;
            U src=post64_start_session(v,&csmLen);
            start668_record(tm,t0,START666_AVAIL,src);
            if(!src) {
                p->lwStartRetry++; p->startLen=csmLen;
                p->ncmStartAgainMs=t0-tm->origin;
                p->ncmStartCount=1+p->lwStartRetry;
            } else p->startIO=src;
            send666(&tm->trace666,t0-tm->origin,START666_AVAIL,src);
            port680_note_recover_start();
            recoverCount++;
            lastRecoverAt=now;
#endif
        }
#elif defined(NEXT642)
        } else if(sentOnce && p->startResult==1 && !stats633(17) && p->lwStartRetry<3) {
            U why=0;
            if(firstRxAt>firstStartAt && now-firstRxAt>=500 && !peerRetryDone) why=1;
            else if(firstNaAt>firstStartAt && now-firstNaAt>=500 && !naRetryDone) why=4;
            else if(!timer1Done && now-firstStartAt>=6000) why=2;
            else if(!timer2Done && now-firstStartAt>=15000) why=3;
            if(why) {
                U t0=GetTickCount(),csmLen=0;
                U src=post64_start_session(v,&csmLen);
                if(!src) {
                    p->lwStartRetry++; p->startLen=csmLen;
                    p->ncmStartAgainMs=t0-tm->origin;
                    p->ncmStartCount=1+p->lwStartRetry;
                } else p->startIO=src;
                if(why==1) peerRetryDone=1;
                else if(why==4) naRetryDone=1;
                else if(why==2) timer1Done=1;
                else timer2Done=1;
            }
        }
#else
        } else if(sentOnce && p->startResult==1 && !stats633(17) && p->lwStartRetry<2) {
            U why=0;
            if(firstRxAt>firstStartAt && now-firstRxAt>=500 && !peerRetryDone) why=1;
            else if(!timer1Done && now-firstStartAt>=6000) why=2;
            else if(!timer2Done && now-firstStartAt>=15000) why=3;
            if(why) {
                U t0=GetTickCount(),csmLen=0;
                U src=post64_start_session(v,&csmLen);
                if(!src) {
                    p->lwStartRetry++; p->startLen=csmLen;
                    p->ncmStartAgainMs=t0-tm->origin;
                    p->ncmStartCount=1+p->lwStartRetry;
                } else p->startIO=src;
                if(why==1) peerRetryDone=1; else if(why==2) timer1Done=1; else timer2Done=1;
            }
        }
#endif
#ifdef NEXT673
        if(now-lastPoll>=50) {
            U mk=0,ml=0;
            U pollT0=GetTickCount();
            U mr=post60_read_msg(v,now,1,&mk,&ml);
            U pollNow=GetTickCount();
            U pollDt=pollNow-pollT0;
            tm->schedPollMs+=pollDt;
            if(pollDt>tm->schedMaxPollMs) tm->schedMaxPollMs=pollDt;
            t640_control(tm,pollNow,mr,mk,ml);
#else
        if(now-lastPoll>=250) {
            U mk=0,ml=0;
#ifdef NEXT645
            U pollT0=GetTickCount();
            Service645Ctx sctx={f,in,out,tm,snap,cleanup,0};
            service645_ctx=&sctx; service645_fn=service645_step;
            U mr=post60_read_msg(v,now,20,&mk,&ml);
            service645_fn=0; service645_ctx=0;
            U pollNow=GetTickCount();
            U pollDt=pollNow-pollT0;
            tm->schedPollMs+=pollDt;
            if(pollDt>tm->schedMaxPollMs) tm->schedMaxPollMs=pollDt;
            t640_control(tm,pollNow,mr,mk,ml);
            if(sctx.lrc==2) break;
            if(sctx.lrc<0) {
#ifdef NEXT688
                disconnected688=1u;
#endif
                p->lwErr=(U)(-sctx.lrc); break;
            }
#else
            U mr=post60_read_msg(v,now,20,&mk,&ml);
            t640_control(tm,GetTickCount(),mr,mk,ml);
#endif
#endif
            if(sentOnce && p->startResult==1 && !stats633(17) &&
               mr==P60_MSG && mk==0x4300 && p->lwStartRetry<
#ifdef NEXT642
               3
#else
               2
#endif
               ) {
                U t0=GetTickCount(),rlen=0;
                U src=post64_start_session(v,&rlen);
#ifdef NEXT668
                start668_record(tm,t0,START666_AVAIL,src);
#endif
                if(!src) {
                    p->lwStartRetry++; p->startLen=rlen;
                    p->ncmStartAgainMs=t0-tm->origin;
                    p->ncmStartCount=1+p->lwStartRetry;
                } else p->startIO=src;
#ifdef NEXT666
                send666(&tm->trace666,t0-tm->origin,START666_AVAIL,src);
#endif
            }
            lastPoll=now;
        }
#ifdef NEXT680
        Sleep(port680_busy()?0:2);
#else
        Sleep(5);
#endif
    }
    if(p->ncmStartCount==0 && firstStartAt) p->ncmStartCount=1+p->lwStartRetry;
    if(tm->flags&T640_SYN) { p->ncmFirstSynMs=tm->synMs; p->ncmFirstSynPort=7000; }
#else
    U csmLen=0,startStart=GetTickCount();
#ifdef NEXT640
    t640_mark(tm,T640_START,&tm->startAtMs,startStart);
#endif
    U src=post64_start_session(v,&csmLen);
    if(!src) { p->startResult=1; p->startLen=csmLen; p->startIO=0; }
    else { p->startResult=src==4?2:3; p->startIO=src; }
    p->startMs=GetTickCount()-startStart;
#ifdef NEXT640
    t640_mark(tm,T640_STARTDONE,&tm->startDoneMs,GetTickCount());
#endif

    U flowStart=GetTickCount();
    U begin=flowStart,lastPoll=begin;
    for(;;) {
        U now=GetTickCount();
#ifdef NEXT688
        if(usb688_is_closed(h)) {
            snap->mode.stop=1;
            if(vidRing680) vidRing680->stop_flag=1u;
            disconnected688=1u;
            break;
        }
#endif
        if(*cleanup || stop19(snap) || now-begin>=30000) break;
        int lrc=pump633((const void*)f,in,out,now,0);
#ifdef NEXT640
        t640_sample(tm,now);
#endif
        if(lrc==2) break;
        if(lrc<0) {
#ifdef NEXT688
            disconnected688=1u;
#endif
            p->lwErr=(U)(-lrc); break;
        }
        if(now-lastPoll>=250) {
            U mk=0,ml=0;
            U mr=post60_read_msg(v,now,20,&mk,&ml);
#ifdef NEXT640
            t640_control(tm,GetTickCount(),mr,mk,ml);
#endif
            if(mr==P60_MSG && mk==0x4300 && p->lwStartRetry<2) {
                U rlen=0;
                if(!post64_start_session(v,&rlen)) p->lwStartRetry++;
            }
            lastPoll=now;
        }
#ifdef NEXT680
        Sleep(port680_busy()?0:2);
#else
        Sleep(5);
#endif
    }
#endif
#ifdef NEXT673
    mux673_stop_in(&v->mux);
#endif
    for(U tries=0;stats633(7)==1 && tries<40;tries++) {
        int stopped=pump633((const void*)f,in,out,GetTickCount(),1);
        if(stopped==2) break;
        Sleep(5);
    }
    if(stats633(7)==1) { *cleanup|=1; p->lwErr=18; }
#ifdef NEXT680
#ifdef NEXT687
    U mf687=perm683?N683_MF_PERMANENT:0u;
    if(vidRing680 && vidRing680->magic==VID680_MAGIC) {
        if(vidRing680->cfg683.audioEnabled) mf687|=N683_MF_AUDIO_EN;
        if(vidRing680->cfg683.nightModeReq) mf687|=N683_MF_NIGHT_MODE;
        if(vidRing680->cfg683.asyncDecode)  mf687|=N683_MF_ASYNC_DEC;
    }
#endif
#ifdef NEXT683
    aud683_set_ring(0);
    if(audRing683) { UnmapViewOfFile(audRing683); audRing683=0; }
    if(audMap683) { CloseHandle(audMap683); audMap683=0; }
#endif
    vid680_set_ring(0);
    if(vidRing680) { UnmapViewOfFile(vidRing680); vidRing680=0; }
    if(vidMap680) { CloseHandle(vidMap680); vidMap680=0; }
#elif defined(NEXT679)
    vid679_set_ring(0);
    if(vidRing679) { UnmapViewOfFile(vidRing679); vidRing679=0; }
    if(vidMap679) { CloseHandle(vidMap679); vidMap679=0; }
#endif
#ifdef NEXT646
    if(intT) {
        if(!f->complete(intT) && !f->abort(intT,0)) *cleanup|=1;
        if(!f->release(intT)) *cleanup|=2;
        intT=0;
    }
    if(intPipe) {
        if(!f->close(intPipe)) *cleanup|=1;
        intPipe=0;
    }
#endif
    p->lwSyn7000=stats633(17);
    p->lwAccepted=stats633(0);
    p->lwBytes=stats633(1);
    p->lwClosed=stats633(2);
    p->lwErrors=stats633(3);
    p->lwRxBlocks=stats633(9);
    p->lwRxPad=stats633(10);
    p->lwRxMulti=stats633(11);
    p->lwMaxFrame=stats633(14);
    p->lwTail=stats633(15);
    p->lwTailNZ=stats633(16);
    p->lwFeedErr=stats633(13);
    p->lwTx=stats633(4);
    p->lwTailSamples=stats633(18);
    p->lwTailZero=stats633(19);
    p->lwTailPrint=stats633(20);
    p->lwTailNonAscii=stats633(21);
    p->lwTailRunZero=stats633(22);
    p->lwFrIPv6=stats633(23);
    p->lwFrUDP=stats633(24);
    p->lwFrTCP=stats633(25);
    p->lwFrICMP6=stats633(26);
    p->lwFrOther=stats633(27);
    p->lwFrNonIP=stats633(28);
    p->lwFrMDNS=stats633(29);
    p->lwFrMLD=stats633(30);
    p->lwFrNS=stats633(31);
    p->lwFrNA=stats633(32);
    p->lwFrRA=stats633(33);
    p->lwFrRS=stats633(34);
    p->lwMdQuery=stats633(35);
    p->lwMdReply=stats633(36);
    p->lwMdQAirplay=stats633(37);
    p->lwMdQRaop=stats633(38);
    p->lwMdQSvc=stats633(39);
    p->lwMdQOther=stats633(40);
    p->lwMdOther=stats633(41);
    p->lwMdOLabLen=stats633(42);
    p->lwMdOLabCnt=stats633(43);
    p->lwMdOUnderscore=stats633(44);
    p->lwMdOAlpha=stats633(45);
    p->lwMdOOtherChar=stats633(46);
    p->lwFrOtherNHHop=stats633(47);
    p->lwFrOtherNHOpt=stats633(48);
    p->lwFrOtherNHFrag=stats633(49);
    p->lwFrOtherNHOther=stats633(50);
    p->lwFrOtherNHLast=stats633(51);
    p->lwFrExtWalked=stats633(52);
    p->lwFrExtUDP=stats633(53);
    p->lwFrExtTCP=stats633(54);
    p->lwFrExtICMP6=stats633(55);
    p->lwFrExtOther=stats633(56);
    p->lwFrExtBad=stats633(57);
    p->lwMdQCompanion=stats633(58);
    p->lwMdQCtrl=stats633(59);
    p->lwMdQCarplay=stats633(60);
    p->lwMdQRemoted=stats633(61);
    p->lwMdQMobdev=stats633(62);
    p->lwClQuery=stats633(63);
    p->lwClReply=stats633(64);
    p->lwQueued=stats633(65);
    p->lwSubmitted=stats633(66);
    p->lwFull=stats633(67);
    p->lwShortWrite=stats633(68);
    p->lwWriteError=stats633(69);
    p->lwCancelled=stats633(70);
    p->lwNonFirst=stats633(71);
    p->lwFragHead=stats633(72);
    p->lwUnclassified=stats633(73);
    p->lwOtherAddr=stats633(74);
    p->lwOtherPort=stats633(75);
    p->lwSaFull=stats633(76);
    p->lwNsFull=stats633(77);
    p->lwNaFull=stats633(78);
    p->lwPhoneSeen=stats633(79);
    p->lwNsSent=stats633(80);
    p->lwNaMatch=stats633(81);
#ifdef NEXT640
    tm->inSubmits=stats633(82);
    tm->ndState=stats633(83); tm->ndSeen=stats633(84);
    tm->ndChanges=stats633(85); tm->ndQueued=stats633(86);
    tm->dstAny=stats633(87); tm->dstTCP=stats633(88); tm->dst7000=stats633(89);
    tm->dstUDP=stats633(90); tm->dstICMP6=stats633(91);
#ifdef NEXT645
    tm->schedOutToCancel=stats633(93); tm->schedOutStopCancel=stats633(94);
    tm->schedInToCancel=stats633(95); tm->schedInStopCancel=stats633(96);
    tm->schedMaxOutWaitMs=stats633(97);
#endif
#ifdef NEXT647
    tm->n647FirstEth=stats633(98); tm->n647Arp=stats633(99);
    tm->n647Ipv4=stats633(100); tm->n647OtherEth=stats633(101);
    tm->n647V4Udp=stats633(102); tm->n647V4Tcp=stats633(103);
    tm->n647V4Syn=stats633(104); tm->n647V4Syn7000=stats633(105);
    tm->n647V4Icmp=stats633(106); tm->n647V4Dhcp=stats633(107);
    tm->n647V4Mdns=stats633(108);
#endif
#ifdef NEXT648
    tm->n648PostAccBlocks=stats633(109); tm->n648PostAccV6=stats633(110);
    tm->n648PostAccNonIP=stats633(111); tm->n648PostAccTx=stats633(112);
    tm->n648TcpFlags=stats633(113); tm->n648TcpMaxPay=stats633(114);
    tm->n648FragProto=stats633(115); tm->n648TcpState=stats633(116);
    tm->n648FirstMethod=stats633(117); tm->n648FirstPath=stats633(118);
#endif
#ifdef NEXT649
    tm->n649ReqCount=stats633(119); tm->n649M1Flags=stats633(120);
    tm->n649M1Len=stats633(121); tm->n649M2Sent=stats633(122);
    tm->n649M3Seen=stats633(123); tm->n649M3Ok=stats633(124);
    tm->n649M4Sent=stats633(125); tm->n649M5Seen=stats633(126);
    tm->n649M5DecOk=stats633(127); tm->n649M6Sent=stats633(128);
    tm->n649PvSeen=stats633(129); tm->n649PvM1Len=stats633(130);
    tm->n649LastErr=stats633(131); tm->n649StageMs=stats633(132);
#ifdef NEXT651
    tm->n651M1Method=stats633(133); tm->n651M4MfiSent=stats633(134);
    tm->n651M4Len=stats633(135); tm->n651M4MfiErr=stats633(136);
    tm->n651PostM4Bytes=stats633(137); tm->n651PostM4First=stats633(138);
#endif
#endif
#ifdef NEXT652
    for(U j=0;j<FIRST652_COUNT;j++) tm->first652[j]=stats633(FIRST652_BASE+j);
#endif
#ifdef NEXT653
    for(U j=0;j<DELIVERY653_COUNT;j++) tm->delivery653[j]=stats633(DELIVERY653_BASE+j);
#endif
#ifdef NEXT654
    for(U j=0;j<EVENTS654_COUNT;j++) tm->events654[j]=stats633(EVENTS654_BASE+j);
#endif
#ifdef NEXT655
    for(U j=0;j<VERIFY655_COUNT;j++) tm->verify655[j]=stats633(VERIFY655_BASE+j);
#endif
#ifdef NEXT656
    for(U j=0;j<POSTM4_656_COUNT;j++) tm->postm4_656[j]=stats633(POSTM4_656_BASE+j);
#endif
#ifdef NEXT657
    for(U j=0;j<POSTM4_657_COUNT;j++) tm->postm4_657[j]=stats633(POSTM4_657_BASE+j);
#endif
#ifdef NEXT658
    for(U j=0;j<POSTM4_658_COUNT;j++) tm->postm4_658[j]=stats633(POSTM4_658_BASE+j);
#ifdef NEXT683
    tm->postm4_658[P658_WindowMs]=perm683?0u:120000u;
#elif defined(NEXT680)
    tm->postm4_658[P658_WindowMs]=120000u;
#elif defined(NEXT677)
    tm->postm4_658[P658_WindowMs]=90000u;
#else
    tm->postm4_658[P658_WindowMs]=60000u;
#endif
#endif
#ifdef NEXT660
    for(U j=0;j<LINK660_COUNT;j++) tm->link660[j]=stats633(LINK660_BASE+j);
#endif
#ifdef NEXT661
    for(U j=0;j<LINK661_COUNT;j++) tm->link661[j]=stats633(LINK661_BASE+j);
#endif
#ifdef NEXT662
    for(U j=0;j<LINK662_COUNT;j++) tm->link662[j]=stats633(LINK662_BASE+j);
#endif
#ifdef NEXT663
    for(U j=0;j<LINK663_COUNT;j++) tm->link663[j]=stats633(LINK663_BASE+j);
#endif
#ifdef NEXT667
    for(U j=0;j<POSTM4_667_COUNT;j++) tm->postm4_667[j]=stats633(POSTM4_667_BASE+j);
#endif
#ifdef NEXT670
    for(U j=0;j<POSTM4_670_COUNT;j++) tm->postm4_670[j]=stats633(POSTM4_670_BASE+j);
#endif
#ifdef NEXT674
    for(U j=0;j<SCREEN674_COUNT;j++) tm->screen674[j]=stats633(SCREEN674_BASE+j);
#endif
#ifdef NEXT675
    for(U j=0;j<TIMELINE675_COUNT;j++) tm->timeline675[j]=stats633(TIMELINE675_BASE+j);
#endif
#ifdef NEXT676
    for(U j=0;j<SCREEN676_COUNT;j++) tm->screen676[j]=stats633(SCREEN676_BASE+j);
#endif
#ifdef NEXT678
    for(U j=0;j<CMD678_COUNT;j++) tm->cmd678[j]=stats633(CMD678_BASE+j);
#endif
#ifdef NEXT680
    for(U j=0;j<NET680_COUNT;j++) tm->net680[j]=stats633(NET680_BASE+j);
#endif
#ifdef NEXT682
    for(U j=0;j<NET682_COUNT;j++) tm->net682[j]=stats633(NET682_BASE+j);
#endif
#ifdef NEXT683
    for(U j=0;j<NET683_COUNT;j++) tm->net683[j]=stats633(NET683_BASE+j);
#ifdef NEXT687
    tm->net683[N683_ModeFlags]=mf687;
#else
    {
        U mf = 0u;
        if(perm683) mf |= N683_MF_PERMANENT;
        if(vidRing680 && vidRing680->magic==VID680_MAGIC) {
            if(vidRing680->cfg683.audioEnabled) mf |= N683_MF_AUDIO_EN;
            if(vidRing680->cfg683.nightModeReq) mf |= N683_MF_NIGHT_MODE;
            if(vidRing680->cfg683.asyncDecode)  mf |= N683_MF_ASYNC_DEC;
        }
        tm->net683[N683_ModeFlags]=mf;
    }
#endif
#endif
#ifdef NEXT684
    for(U j=0;j<NET684_COUNT;j++) tm->net684[j]=stats633(NET684_BASE+j);
    pair684_stats(s);
#endif
#ifdef NEXT687
    for(U j=0;j<NET687_COUNT;j++) tm->net687[j]=stats633(NET687_BASE+j);
    tm->net687[N687_UsbAcceptFlags]=s->usbAcceptFlags687;
#endif
#ifdef NEXT688
    for(U j=0;j<NET688_COUNT;j++) tm->net688[j]=stats633(NET688_BASE+j);
    tm->net688[N688_DirectCfg6]=s->directCfg6_688;
#endif
    p->startSeqCount=tm->pollStored;
    for(U qi=0;qi<4;qi++) { p->startSeqKind[qi]=tm->ctlKind[qi]; p->startSeqLen[qi]=tm->ctlLen[qi]; }
#endif
    p->lwMs=GetTickCount()-begin;
    p->lwStage=4;
    if(!f->close(out)) *cleanup|=1;
    if(!f->close(in)) *cleanup|=1;
    in=out=0;
done:
#ifdef NEXT651
    pair651_clear_mfi();
#endif
#ifdef NEXT688
    if(alt5 && !disconnected688 && !usb688_is_closed(h)) {
#else
    if(alt5) {
#endif
        Rx22 io2; io2.usb=io2.os=0;
        U back=alt22(f,h,snap,&io2,cleanup,dataIf,scratch,6);
        if(!back) back=alt22(f,h,snap,&io2,cleanup,dataIf,scratch,7);
        p->lwReserved=back?2:1;
        if(back) *cleanup|=32;
    }
    p->lwStage=5;
}
