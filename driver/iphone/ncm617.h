// 6.17 A borrows the outer port22 IN pipe. 6.17 B and both 6.18 arms
// own a second, temporary set of pipes. 6.20 varies the MAC source, not the pipes.
// 6.29 borrows outer port22's interface 3 alt1 0x87 IN pipe and owns only OUT 0x05.
// Only profile22-validated USB endpoints are used, never shared addresses.
#pragma once

static U ncm617_open(Pair46Work *v,Ncm65 *c,U *restore5) {
#ifndef NEXT628
    static const B in5[7]={7,5,0x88,2,0,2,0};
    static const B out5[7]={7,5,0x06,2,0,2,0};
#endif
#if defined(NEXT628) && !defined(NEXT629)
    static const B in3[7]={7,5,0x87,2,0,2,0};
#endif
    static const B out3[7]={7,5,0x05,2,0,2,0};
    static const B templateMac[6]={2,0,0,0,0,2};
    const Host19 *f=v->mux.a;
    Pair46Stat *p=&v->mux.s->pair;
    Snapshot *snap=&v->mux.s->after;
    U mode=p->ncmMode,h=host65,*cleanup=v->mux.cleanup;
    B *scratch=ncm617_scratch(v);
    p->ncmStage=1;
    if(mode!=1 && mode!=2) return 14;
#ifdef NEXT628
    if(mode!=1 || p->ncmUif!=3) return 14;
    const U use5=0;
#elif defined(NEXT618)
    if(p->ncmUif!=post618_uif(mode)) return 14;
    const U use5=1;
#else
    p->ncmUif=3;
    const U use5=mode==2;
#endif
#ifdef NEXT620
    p->ncmMacCtrlIf=0;
#else
    p->ncmMacCtrlIf=2;
#endif
    p->ncmCtrlIf=use5?4:2;
    p->ncmDataIf=use5?5:3;
    if(!h || !f->getAlt || !f->setAlt || !f->open || !f->close || !f->bulk) return 14;
    if(*cleanup || stop19(snap)) return 9;
    memcpy(ncmHostMac,templateMac,sizeof(templateMac));
#ifdef NEXT619
    mac619_compare(f,h,snap,cleanup,scratch,p);
#ifdef NEXT620
    if(!p->ncmMacRead || p->ncmMacCtrlIf!=mode*2) return 15;
#endif
#else
    p->ncmMacRead=ncm65_read_mac(f,h,snap,cleanup,scratch);
#endif
    U match=1;
    for(U i=0;i<6;i++) if(ncmHostMac[i]!=templateMac[i]) match=0;
    p->ncmIdMatch=match;
    if(*cleanup || stop19(snap)) return 9;

    p->ncmStage=2;
#ifdef NEXT629
    // 6.29: post60 runs inside outer port22, which has already selected
    // interface 3 alt 1 and opened 0x87 IN into ncm3InPipe. Reuse that
    // pipe; do not reopen it, do not close it, and leave alt restore to
    // the outer port22. Only OUT 0x05 is owned here.
    p->ncmStage=3;
    c->inPipe=ncm3InPipe;
    if(!c->inPipe) return 12;
    if(stop19(snap)) return 9;
    p->ncmStage=4;
    c->outPipe=f->open(h,out3);
    return c->outPipe?0:12;
#elif defined(NEXT628)
    {
        // 6.28: first CDC-NCM data interface (ctrl 2 / data 3 alt 1).
        // Tolerate interface 3 already being at alt 1 (outer path may leave
        // it selected), otherwise select alt 1 explicitly; restore alt 0.
        Rx22 io;
        io.usb=io.os=0;
        U t=f->getAlt(h,0,0,0x100,3,scratch);
        U rc=wait22(f,t,snap,&io,cleanup,3,0);
        if(rc || *cleanup || stop19(snap)) return rc?rc:9;
        if(scratch[0]!=1) {
            t=f->setAlt(h,0,0,0x100,3,1);
            rc=wait22(f,t,snap,&io,cleanup,6,0);
            if(rc || *cleanup || stop19(snap)) return rc?rc:9;
            t=f->getAlt(h,0,0,0x100,3,scratch);
            rc=wait22(f,t,snap,&io,cleanup,3,0);
            if(rc || *cleanup || stop19(snap)) return rc?rc:9;
            if(scratch[0]!=1) return 10;
        }
        *restore5=1;
    }
    p->ncmStage=3;
    c->inPipe=f->open(h,in3);
    if(!c->inPipe) return 12;
    if(stop19(snap)) return 9;
    p->ncmStage=4;
    c->outPipe=f->open(h,out3);
    return c->outPipe?0:12;
#else
    if(use5) {
        // Take ownership only if alt 0 was actually verified. Once a
        // SET_INTERFACE is attempted, a failed completion is ambiguous:
        // roll it back even if the transfer itself reported an error.
        Rx22 io;
        io.usb=io.os=0;
        U rc=alt22(f,h,snap,&io,cleanup,5,scratch,1);
        if(rc || *cleanup || stop19(snap)) return rc?rc:9;
        *restore5=1;
        rc=alt22(f,h,snap,&io,cleanup,5,scratch,2);
        if(rc || *cleanup || stop19(snap)) return rc?rc:9;
        rc=alt22(f,h,snap,&io,cleanup,5,scratch,3);
        if(rc || *cleanup || stop19(snap)) return rc?rc:9;
    }
    p->ncmStage=3;
    c->inPipe=use5?f->open(h,in5):ncm3InPipe;
    if(!c->inPipe) return 12;
    if(stop19(snap)) return 9;
    p->ncmStage=4;
    c->outPipe=f->open(h,use5?out5:out3);
    return c->outPipe?0:12;
#endif
}

static void ncm617_close(Pair46Work *v,Ncm65 *c,U restore5,B *buf) {
    const Host19 *f=v->mux.a;
    Pair46Stat *p=&v->mux.s->pair;
    Snapshot *snap=&v->mux.s->after;
    U *cleanup=v->mux.cleanup;
    B *scratch=ncm617_scratch(v);
#ifdef NEXT629
    // The borrowed 0x87 IN pipe and interface 3 alt 1 belong to outer
    // port22; close only our OUT 0x05 and leave outer cleanup untouched.
    (void)restore5; (void)snap; (void)scratch;
    p->ncmRestore=0;
    if(c->outPipe && !f->close(c->outPipe)) *cleanup|=16;
#elif defined(NEXT628)
    if(c->outPipe && !f->close(c->outPipe)) *cleanup|=16;
    if(c->inPipe && !f->close(c->inPipe)) *cleanup|=16;
    if(restore5) {
        Rx22 io;
        io.usb=io.os=0;
        U back=*cleanup?9:alt22(f,host65,snap,&io,cleanup,3,scratch,6);
        if(!back) back=alt22(f,host65,snap,&io,cleanup,3,scratch,7);
        p->ncmRestore=back?2:1;
        if(back) *cleanup|=32;
    }
#else
    if(c->outPipe && !f->close(c->outPipe)) *cleanup|=16;
    if(restore5 && c->inPipe && !f->close(c->inPipe)) *cleanup|=16;
    if(restore5) {
        Rx22 io;
        io.usb=io.os=0;
        // Don't submit on top of an unretired transfer/pipe. alt22 phases
        // 6/7 still allow a bounded restore after the user requests stop.
        U back=*cleanup?9:alt22(f,host65,snap,&io,cleanup,5,scratch,6);
        if(!back) back=alt22(f,host65,snap,&io,cleanup,5,scratch,7);
        p->ncmRestore=back?2:1;
        if(back) *cleanup|=32;
    }
#endif
    if(buf) {
        if(*cleanup&19) *cleanup|=4;  // retain if USB may still own it
        else {
            wipe46(buf,32768);
            if(LocalFree(buf)) *cleanup|=8;
        }
    }
    if(!(*cleanup&19)) wipe46(scratch,2048);
    wipe46(ncmHostMac,sizeof(ncmHostMac));
    p->ncmInTry=c->inTry; p->ncmInTimeout=c->inTimeout;
    p->ncmOutTry=c->outTry; p->ncmOutTimeout=c->outTimeout;
    p->ncmOutOk=c->outOk; p->ncmFirstOutMs=c->firstOutMs;
    p->ncmFirstFrameMs=c->firstFrameMs;
}
