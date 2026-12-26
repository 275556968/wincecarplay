// Descriptor boundaries and counts were checked by scan19. Only the known
// interface 1, alt 0 and both observed full-size bulk endpoints qualify.
static void endpoints28(const B *p,U n,B ep[][8]) {
    U active=0,mask=0;
    ep[2][0]=0;
    for(U i=9;i<n;i+=p[i]) {
        const B *d=p+i;
        if(d[1]==4) active=d[2]==1 && !d[3] && d[4]==2 && d[5]==255 && d[6]==254 && d[7]==2;
#ifdef NEXT644
        if(active && d[1]==5 && d[0]==7 && d[3]==2 && le16_21(d+4)==512) {
            U k=(d[2]&0x80)?0u:1u;
            for(U j=0;j<7;j++) ep[2+k][j]=d[j];
            mask|=1u<<k;
        }
#else
        if(active && d[1]==5 && d[0]==7 && d[3]==2 && le16_21(d+4)==512 &&
           (d[2]==0x85 || d[2]==4)) {
            U k=d[2]==4;
            for(U j=0;j<7;j++) ep[2+k][j]=d[j];
            mask|=1u<<k;
        }
#endif
    }
    if(mask!=3) ep[2][0]=0;
}
