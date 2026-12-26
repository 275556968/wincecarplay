/* Read the real interface MAC from the NCM descriptor; never persist addresses or payloads. */
extern int boot(U,const B *);
extern void bind634(B *);
extern int pump633(const void *,U,U,U,U);
extern U stats633(U);
static Traffic24 *traffic634;
static Rx22 *first634;
void count634(const B *buf,U n,U sending){
    Traffic24 *v=traffic634;
    if(sending){v->tries++;return;}
    Rx22 extra={0};
    Rx22 *r=v->blocks?&extra:first634;
    r->count=n;
    r->ntb=parse22(buf,n,r);
    if(r->ntb==1)inspect24(buf,n,v,v->elapsed);
    else v->tail=r->ntb;
}
static U desc634(const Host19 *f,U h,Snapshot *s,U *cleanup,B type,B idx,U lang,B *buf,U len,U *got) {
    if(!f->descriptor) return 5;
    if(stop19(s) || *cleanup) return 9;
    U flags=0x180;
    if(type==3) flags|=0x200;
    U t=f->descriptor(h,0,0,flags,type,idx,lang,(W)len,buf);
    if(!t) return 5;
    Rx22 io; io.usb=io.os=0;
    U n=0;
    U rc=wait22(f,t,s,&io,cleanup,5,&n);
    if(got) *got=n;
    return rc;
}
static U mac634(const Host19 *f,U h,Snapshot *s,U *cleanup,B *buf,B *mac) {
    for(U i=0;i<8;i++) {
        U n=0;
        U rc=desc634(f,h,s,cleanup,2,(B)i,0,buf,9,&n);
        if(rc) return 2;
        if(n!=9 || buf[0]!=9 || buf[1]!=2) return 2;
        if(buf[5]!=5) continue;
        U len=(U)buf[2]|((U)buf[3]<<8);
        if(len<9 || len>512) return 3;
        rc=desc634(f,h,s,cleanup,2,(B)i,0,buf,len,&n);
        if(rc || n!=len) return 2;
        U cur=0,idx=0;
        for(U pos=0;pos<len;) {
            U dl=buf[pos],dt=buf[pos+1];
            if(dl<2 || pos+dl>len) return 3;
            if(dt==4 && dl>=9) cur=buf[pos+2];
            else if(dt==0x24 && cur==4 && dl>=4 && buf[pos+2]==0x0f) idx=buf[pos+3];
            pos+=dl;
        }
        if(!idx) return 4;
        rc=desc634(f,h,s,cleanup,3,(B)idx,0x0409,buf,256,&n);
        if(rc || n<4 || n>256 || buf[0]<4 || buf[0]>n || buf[1]!=3 || (buf[0]&1)) return 5;
        U sl=buf[0];
        char hx[12]; U hn=0;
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
        for(U j=0;j<6;j++) mac[j]=parsed[j];
        return 1;
    }
    return 4;
}
static U host634(const Host19 *f,U h,U in,const B *ep,Snapshot *s,B *buf,
                 U *cleanup,Traffic24 *v,U begin,Rx22 *r) {
    if(ep[2]!=6 || !f->descriptor || !f->abort || !f->release || !f->status || !f->complete)return 3;
#if defined(NET636)
    for(U k=0;k<14;k++)v->net[k]=0;
#elif defined(NET635)
    for(U k=0;k<12;k++)v->net[k]=0;
#else
    for(U k=0;k<10;k++)v->net[k]=0;
#endif
    v->macState=0;
    B mac[6];
    U mrc=mac634(f,h,s,cleanup,buf,mac);
    v->macState=mrc;
    if(mrc!=1)return 20;
    U out=f->open(h,ep);
    if(!out)return 12;
    U result=0,retiring=0;
    if(boot(5,mac))result=17;
    else {
        traffic634=v;first634=r;
        bind634(buf);
        for(U i=0;;i++){
            U now=GetTickCount();
            v->elapsed=now-begin;
            U stop=stop19(s)||v->elapsed>=30000||i>=6100||retiring;
            int rc=pump633(f,in,out,now,stop);
            if(rc==-8 || rc==-9){
                if(++retiring>=100){*cleanup|=rc==-8?1:2;result=18;break;}
            }else if(rc==2){
                result=stop19(s)?9:1;break;
            }else if(rc==1)v->timeouts++;
            else if(rc==-5)v->layout++;
            else if(rc<0){result=19;break;}
            Sleep(5);
        }
        for(U k=0;k<4;k++)v->net[k]=stats633(k);
        v->net[4]=stats633(7); v->net[5]=retiring;
        v->net[6]=stats633(9); v->net[7]=stats633(10);
        v->net[8]=stats633(11); v->net[9]=stats633(12);
#ifdef NET635
        v->net[10]=stats633(13); v->net[11]=stats633(14);
#ifdef NET636
        v->net[12]=stats633(15); v->net[13]=stats633(16);
#endif
#endif
        bind634(0);traffic634=0;first634=0;
    }
    if(!(*cleanup&3) && !f->close(out))*cleanup|=16;
    return result;
}
