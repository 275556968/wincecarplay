// iAP2 Power Status, battery-level subset. No I/O or power-source controls.
// Run the two command encoders in local scratch space only. An identification
// verdict does not authorize subscriptions.
static __attribute__((noinline)) U power57_control(B *out,U capacity,int start) {
    U n=start?10:6;
    if(capacity<n) return 0;
    put16link(out,0x4040);
    put16link(out+2,n);
    put16link(out+4,start?0xae00:0xae02);
    if(start) {
        put16link(out+6,4);
        put16link(out+8,6); // BatteryChargeLevel, empty request parameter
    }
    return n;
}
// Classify only a complete update containing a single valid battery level.
// Other well-framed fields are skipped. Retain neither the packet nor level.
static int power57_update(const B *p,U n) {
    if(n<6 || get16link(p)!=0x4040 || get16link(p+2)!=n || get16link(p+4)!=0xae01) return 0;
    int seen=0;
    for(U i=6;i<n;) {
        if(n-i<4) return 0;
        U len=get16link(p+i);
        if(len<4 || len>n-i) return 0;
        if(get16link(p+i+2)==6) {
            if(seen || len!=6 || get16link(p+i+4)>100) return 0;
            seen=1;
        }
        i+=len;
    }
    return seen;
}
static int power57_check(void) {
    static const B start[]={0x40,0x40,0,10,0xae,0,0,4,0,6};
    static const B stop[]={0x40,0x40,0,6,0xae,2};
    B update[]={0x40,0x40,0,12,0xae,1,0,6,0,6,0,100};
    B out[10];
    if(power57_control(out,9,1) || power57_control(out,5,0)) return 0;
    if(power57_control(out,sizeof(out),1)!=sizeof(start)) return 0;
    for(U i=0;i<sizeof(start);i++) if(out[i]!=start[i]) return 0;
    if(power57_control(out,sizeof(out),0)!=sizeof(stop)) return 0;
    for(U i=0;i<sizeof(stop);i++) if(out[i]!=stop[i]) return 0;
    if(!power57_update(update,sizeof(update))) return 0;
    update[11]=101;
    return !power57_update(update,sizeof(update));
}
