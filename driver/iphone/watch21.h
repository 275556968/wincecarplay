// Called only in the user-mode helper while the first callback is waiting.
// Re-open the exact volatile tree and verify ownership, structure, DLL and
// previous value before updating the preference for the *next* enumeration.
static U prefer21(Session20 *x) {
    if(!armed || !owned12 || !wrote15 || !verified15 || changed21 || !rwrite) return 13;
    U handles[5],levels=0;
    U rc=ropen(0x80000002,LOAD12,0,0,&handles[0]);
    if(rc) return rc;
    for(U j=0;j<4 && !rc;j++) {
        rc=ropen(handles[j],parts12[j],0,0,&handles[j+1]);
        if(rc) break;
        levels++;
        U k=handles[j+1],keys=BAD,values=BAD;
        rc=check12(k,OWNER12,3,stamp12,sizeof(stamp12));
        if(!rc) rc=rinfo(k,0,0,0,&keys,0,0,&values,0,0,0,0);
        if(!rc && (keys!=(j==3?0u:1u) || values!=(j<2?1u:2u))) rc=183;
    }
    if(!rc) rc=check12(handles[4],L"DLL",1,DLL12,sizeof(DLL12));
    if(!rc) rc=check12(handles[3],PREF15,4,&preferred15,4);
    if(!rc && (x->prefStage!=1 || snap->gate!=OPEN12 || snap->mode.stop)) rc=995;
    if(!rc) {
        rc=rwrite(handles[3],PREF15,0,4,&preferred21,4);
        if(!rc) {
            changed21=1;
            rc=check12(handles[3],PREF15,4,&preferred21,4);
        }
    }
    for(U j=0;j<=levels;j++) rclose(handles[levels-j]);
    return rc;
}
static void report21(const Session20 *x) {
    field(L"prefStage=",x->prefStage); field(L" prefError=",x->prefError);
    field(L" waitMs=",x->prefWait); field(L" wrote5=",changed21); add(L"\r\n");
    for(U i=0;i<2;i++) {
        const Config21 *d=x->detail+i;
        if(!d->value) continue;
        field(L"configuration=",d->value); field(L" controls=",d->count); add(L"\r\n");
        for(U j=0;j<d->count && j<2;j++) {
            const Port21 *p=d->ports+j;
            field(L"ctrlIF=",p->control); field(L" notify=",p->notify);
            field(L" dataIF=",p->data); field(L" alt=",p->alt);
            field(L" in=",p->bulkIn); field(L" out=",p->bulkOut);
            field(L" inMax=",p->inSize); field(L" outMax=",p->outSize);
            field(L" union=",p->slave); field(L" iad=",p->iad); field(L" association=",p->association);
            field(L" bcdNCM=",p->version); field(L" caps=",p->caps); add(L"\r\n");
#ifdef NEXT644
            if(i!=1) continue;
#else
            if(i) continue;
#endif
            const Ntb21 *r=x->ntb+j;
            field(L"ntbIF=",p->control); field(L" result=",r->result);
            field(L" bytes=",r->count); field(L" usbError=",r->usb); field(L" osError=",r->os);
            add(L"\r\n");
            if(r->result==1 || r->result==10) {
                const volatile U *v=r->fields;
                field(L"length=",v[0]); field(L" formats=",v[1]); field(L" inMaxBytes=",v[2]);
                field(L" inDivisor=",v[3]); field(L" inRemainder=",v[4]); field(L" inAlign=",v[5]);
                field(L" outMaxBytes=",v[6]); field(L" outDivisor=",v[7]);
                field(L" outRemainder=",v[8]); field(L" outAlign=",v[9]); field(L" outDatagrams=",v[10]);
                add(L"\r\n");
            }
        }
    }
}
