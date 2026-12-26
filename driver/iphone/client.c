// WinCE passive USB client. No install hook, registry, file, pipe, or transfer operations.
#include "abi.h"
static U le16(const B *b) { return b[0]|(b[1]<<8); }
static int network(const B *d) { return d[5]==255 && d[6]==253 && d[7]==1; }
static void reset(Result *r) {
    r->status=NO_NETWORK;
    r->config=r->number=r->alternate=r->in_addr=r->out_addr=0;
    r->in_size=r->out_size=r->alt_mask=r->config_count=0;
}
static U invalid(Result *r,U status) {
    reset(r); return r->status=status;
}
typedef struct { U in,out,in_max,out_max; } Pair;
static int endpoint(Pair *pair,const B *p) {
    U addr=p[2],size=le16(p+4);
    if(p[0]<7 || p[1]!=5 || (p[3]&3)!=2 || !(addr&15) || (addr&0x70)) return 0;
    if(size!=8 && size!=16 && size!=32 && size!=64 && size!=512) return 0;
    if(addr&128) {
        if(pair->in) return 0;
        pair->in=addr; pair->in_max=size;
    } else {
        if(pair->out) return 0;
        pair->out=addr; pair->out_max=size;
    }
    return 1;
}
static int offer(Result *r,const B *d,const Pair *p) {
    U n=d[2],alt=d[3];
    if(alt>15 || (r->status!=NO_NETWORK && r->number!=n)) return 0;
    if(r->status==NO_NETWORK) { r->number=n; r->status=NO_DATA_ALT; }
    if(!d[4]) return 1;
    if(d[4]!=2 || !p->in || !p->out || (r->alt_mask&(1u<<alt))) return 0;
    r->alt_mask|=1u<<alt;
    // Prefer alternate 1 when available. Do not request a change of alternate setting.
    if(r->status!=MATCH || alt==1) {
        r->status=MATCH; r->alternate=alt;
        r->in_addr=p->in; r->out_addr=p->out;
        r->in_size=p->in_max; r->out_size=p->out_max;
    }
    return 1;
}
// Parse a complete raw configuration, including alternate interface settings.
U IPDescribe(U vid,U pid,const B *data,U size,Result *r) {
    if(!r) return ABI_ERROR;
    reset(r);
    if(vid!=PHONE_VID || pid!=PHONE_PID) return invalid(r,NOT_TARGET);
    if(!data || size<9 || size>16384 || data[0]!=9 || data[1]!=2 ||
       le16(data+2)!=size || !data[4] || data[4]>16 || !data[5]) return invalid(r,MALFORMED);
    r->config=data[5];
    U seen[16],count=0;
    for(U i=0;i<16;i++) seen[i]=0;
    U pos=9;
    while(pos<size) {
        const B *d=data+pos;
        if(size-pos<2 || d[0]<2 || d[0]>size-pos) return invalid(r,MALFORMED);
        pos+=d[0];
        if(d[1]!=4) {
            if(d[1]==5 || d[1]==2 || d[1]==1) return invalid(r,MALFORMED);
            continue;
        }
        if(d[0]!=9 || d[2]>=16 || d[3]>=16 || d[4]>15 ||
           (seen[d[2]]&(1u<<d[3]))) return invalid(r,MALFORMED);
        if(!seen[d[2]]) count++;
        seen[d[2]]|=1u<<d[3];
        U endpoints=0;
        Pair p={0,0,0,0};
        while(pos<size) {
            const B *e=data+pos;
            if(size-pos<2 || e[0]<2 || e[0]>size-pos || e[1]==2 || e[1]==1) return invalid(r,MALFORMED);
            if(e[1]==4) break;
            if(e[1]==5) {
                if(e[0]<7 || (network(d) && !endpoint(&p,e))) return invalid(r,MALFORMED);
                endpoints++;
            }
            pos+=e[0];
        }
        if(endpoints!=d[4] || (network(d) && !offer(r,d,&p))) return invalid(r,MALFORMED);
    }
    if(count!=data[4]) return invalid(r,MALFORMED);
    for(U i=0;i<16;i++) if(seen[i] && !(seen[i]&1)) return invalid(r,MALFORMED);
    return r->status;
}
// Use the OS-provided accessors for the active configuration. Never guess array strides.
U IPInspect(U handle,const UsbFns *api,const Interface *bound,Result *r) {
    if(!r) return ABI_ERROR;
    reset(r);
    if(!handle || !api || api->bytes<sizeof(UsbFns) || !api->info || !api->lookup)
        return invalid(r,ABI_ERROR);
    const Device *dev=api->info(handle);
    if(!dev || dev->bytes!=sizeof(Device) || dev->desc[0]!=18 || dev->desc[1]!=1)
        return invalid(r,ABI_ERROR);
    if(le16(dev->desc+8)!=PHONE_VID || le16(dev->desc+10)!=PHONE_PID) return invalid(r,NOT_TARGET);
    if(bound) {
        if(bound->bytes!=sizeof(Interface) || bound->desc[0]!=9 || bound->desc[1]!=4) return invalid(r,ABI_ERROR);
        if(!network(bound->desc)) return invalid(r,NOT_TARGET);
    }
    const Config *cfg=dev->active;
    if(!cfg || cfg->bytes!=sizeof(Config) || cfg->desc[0]!=9 || cfg->desc[1]!=2 ||
       !cfg->desc[4] || cfg->desc[4]>16 || !cfg->desc[5]) return invalid(r,ABI_ERROR);
    r->config_count=dev->desc[17]; r->config=cfg->desc[5];
    for(U n=0;n<16;n++) {
        if(bound && bound->desc[2]!=n) continue;
        for(U alt=0;alt<16;alt++) {
            const Interface *i=api->lookup(dev,n,alt);
            if(!i) { if(!alt) break; continue; }
            if(i->bytes!=sizeof(Interface) || i->desc[0]!=9 || i->desc[1]!=4 ||
               i->desc[2]!=n || i->desc[3]!=alt) return invalid(r,ABI_ERROR);
            if(!network(i->desc)) { if(!alt) break; continue; }
            U count=i->desc[4];
            if(count>2 || (count && !i->endpoints)) return invalid(r,MALFORMED);
            Pair p={0,0,0,0};
            for(U j=0;j<count;j++) {
                const Endpoint *e=i->endpoints+j;
                if(e->bytes!=sizeof(Endpoint)) return invalid(r,ABI_ERROR);
                if(!endpoint(&p,e->desc)) return invalid(r,MALFORMED);
            }
            if(!offer(r,i->desc,&p)) return invalid(r,MALFORMED);
        }
    }
    return r->status;
}
U USBDeviceAttach(U handle,const UsbFns *api,const Interface *bound,const C *id,
                  U *accept,const void *settings,U reserved) {
    (void)id; (void)settings; (void)reserved;
    if(!accept) return 0;
    *accept=0; // Always allow USBD to continue searching for other clients.
    U map=CreateFileMappingW(0xffffffff,0,4,0,sizeof(Channel),SESSION);
    if(!map) return 0;
    Channel *channel=MapViewOfFile(map,2,0,0,sizeof(Channel));
    U ok=0;
    if(channel) {
        if(channel->tag==READY) {
            Result r;
            U status=IPInspect(handle,api,bound,&r);
            if(status!=NOT_TARGET) {
                channel->result=r;
                channel->tag=DONE;
                ok=(status==MATCH);
            }
        }
        UnmapViewOfFile(channel);
    }
    CloseHandle(map);
    return ok;
}
int entry(U module,U reason,void *reserved) {
    (void)module; (void)reason; (void)reserved; return 1;
}
