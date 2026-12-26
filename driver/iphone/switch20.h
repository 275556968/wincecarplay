// Identify one NCM function per configuration via CDC Union (master/slave).
// Invoked only after scan19 validates all descriptor bounds and lengths.
static void network20(const B *p,U n,Net20 *out) {
    U master=256,slave=256,notify=0,onMaster=0;
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]==4) {
            onMaster=!d[3] && d[5]==2 && d[6]==13 && !d[7];
            if(onMaster) { if(master!=256) return; master=d[2]; }
        } else if(onMaster && d[1]==0x24 && d[0]==5 && d[2]==6 && d[3]==master)
            slave=d[4];
        else if(onMaster && d[1]==5 && (d[3]&3)==3 && (d[2]&128))
            notify=d[2];
    }
    if(master==256 || slave==256 || slave==master) return;
    U match=0,alt=0,in=0,tx=0,isize=0,osize=0;
    for(U j=9;j<n;j+=p[j]) {
        const B *d=p+j;
        if(d[1]==4) {
            match=d[2]==slave && d[4]==2 && d[5]==10 && !d[6] && d[7]<=1;
            alt=d[3]; in=tx=0;
        } else if(match && d[1]==5 && (d[3]&3)==2) {
            U size=d[4]|(d[5]<<8);
            if(!size) return;
            if(d[2]&128) { in=d[2]; isize=size; } else { tx=d[2]; osize=size; }
            if(in && tx) {
                out->control=master; out->interrupt=notify; out->data=slave; out->alt=alt;
                out->bulkIn=in; out->bulkOut=tx; out->inSize=isize; out->outSize=osize;
                return;
            }
        }
    }
}
// Use only the local descriptor scan. Do not take request parameters or the
// decision to switch from editable fields in the interprocess report.
static U profile20(U i,const Config19 *r) {
    static const B bytes[]={39,149,62,117},counts[]={1,3,2,3},flags[]={0,0,1,9};
    return i<4 && r->value==i+1 && r->length==bytes[i] &&
           r->interfaces==counts[i] && r->features==flags[i];
}
