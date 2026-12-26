// The first callback waits briefly for the user process to verify its own
// updated volatile preference. Never call the registry from USBDeviceAttach.
static int prepare21(Session20 *x,Snapshot *s) {
    U start=GetTickCount();
    x->prefStage=1;
    for(U j=0;j<250 && x->prefStage==1 && !stop19(s) && GetTickCount()-start<2500;j++)
        Sleep(10);
    if(x->prefStage==1) InterlockedCompareExchange(&x->prefStage,stop19(s)?5:4,1);
    x->prefWait=GetTickCount()-start;
    return x->prefStage==2 && x->prefWait<2500 && !stop19(s);
}
static U le16_21(const B *p) { return p[0]|(p[1]<<8); }
static U le32_21(const B *p) { return le16_21(p)|(le16_21(p+2)<<16); }

// scan19 has checked each descriptor's length, interface count and boundaries.
// Process each NCM function independently. Never treat adjacency as a Union.
static void pair21(const B *p,U n,Port21 *out,U ctrl) {
    U on=0,slave=256,iad=256,conflict=0;
    out->control=ctrl;
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]==4) on=d[2]==ctrl && !d[3];
        else if(d[1]==11 && d[0]==8 && d[2]==ctrl && d[3]==2 && d[4]==2 && d[5]==13)
            iad=ctrl+1;
        else if(on && d[1]==0x24 && d[0]>=3) {
            if(d[2]==6) {
                if(d[0]!=5 || d[3]!=ctrl || slave!=256) conflict=1;
                else slave=d[4];
            } else if(d[2]==0x1a && d[0]>=6) {
                out->version=le16_21(d+3); out->caps=d[5];
            }
        } else if(on && d[1]==5 && (d[3]&3)==3 && (d[2]&128)) out->notify=d[2];
    }
    out->slave=slave; out->iad=iad;
    if(conflict || (slave!=256 && iad!=256 && slave!=iad)) { out->association=4; return; }
    U target=slave!=256?slave:iad!=256?iad:ctrl+1;
    U match=0,alt=0,in=0,tx=0,isize=0,osize=0;
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]==4) {
            match=d[2]==target && d[4]==2 && d[5]==10 && !d[6] && d[7]<=1;
            alt=d[3]; in=tx=0;
        } else if(match && d[1]==5 && (d[3]&3)==2) {
            U size=le16_21(d+4);
            if(!size) return;
            if(d[2]&128) { in=d[2]; isize=size; } else { tx=d[2]; osize=size; }
            if(in && tx) {
                out->data=target; out->alt=alt;
                out->bulkIn=in; out->bulkOut=tx; out->inSize=isize; out->outSize=osize;
                out->association=slave!=256?1:iad!=256?2:3;
                return;
            }
        }
    }
}
// Return at most two local control IDs. Do not accept a target from the shared report.
static U map21(const B *p,U n,Config21 *out,B *ids) {
    U count=0;
    out->value=p[5];
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]!=4 || d[3] || d[5]!=2 || d[6]!=13 || d[7]) continue;
        if(count<2) {
            ids[count]=d[2];
            pair21(p,n,&out->ports[count],d[2]);
        }
        count++;
    }
    out->count=count;
    return count;
}
#ifdef RX22
static U ntb21(
#else
static void ntb21(
#endif
                  const Host19 *f,U h,Snapshot *s,B *buf,U *cleanup,Session20 *x,
                  const B *ids,U targets) {
    Mode19 *m=&s->mode;
#ifdef RX22
    U checked=0;
#endif
    for(U j=0;j<targets;j++) {
        if(stop19(s)) break;
        Ntb21 *r=&x->ntb[j];
        s->step=10+j;
        U rc=get19(f,h,s,buf,5,ids[j],28,cleanup);
        r->count=m->count; r->usb=m->usb; r->os=m->os;
        m->op=3; m->index=0; m->count=4; m->usb=0; m->os=0;
        if(rc) { r->result=rc; break; }
        static const B offsets[]={0,2,4,8,10,12,16,20,22,24,26};
        for(U i=0;i<11;i++) {
            const B *q=buf+offsets[i];
            r->fields[i]=(i==2 || i==6)?le32_21(q):le16_21(q);
        }
        // This is a diagnostic, not negotiation. Never allocate using phone-supplied sizes.
        if(le16_21(buf)!=28 || !(le16_21(buf+2)&3) ||
           le32_21(buf+4)<2048 || le32_21(buf+16)<2048) {
            r->result=10; break;
        }
        r->result=1;
#ifdef RX22
        // Compare local transfer bytes with NB01. The mapped report is output only.
        if(le16_21(buf+2)==3 && le32_21(buf+4)==32764 && le32_21(buf+16)==32764 &&
           le16_21(buf+8)==4 && !le16_21(buf+10) && le16_21(buf+12)==4 &&
           le16_21(buf+20)==4 && !le16_21(buf+22) && le16_21(buf+24)==4 && le16_21(buf+26)==512)
            checked++;
#endif
    }
#ifdef RX22
    return checked==2;
#endif
}
