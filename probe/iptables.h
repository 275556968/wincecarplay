typedef U (*TableFn)(void*,U*,U);
typedef struct { U count; void *items; } WirelessList;
typedef struct {
    C name[256]; U idx,type,mtu,speed,physLen; unsigned char phys[8];
    U admin,oper,counters[13],descLen; unsigned char desc[256];
} Interface;
typedef struct { U addr,idx,mask,broadcast,reasm; W unused,flags; } Address;
_Static_assert(sizeof(Interface)==860 && sizeof(Address)==24,"32-bit MIB");
typedef struct { U n; Interface row[32]; } Interfaces;
typedef struct { U n; Address row[64]; } Addresses;
enum { BAD_LAYOUT=0xf000, NO_API=0xf001, NO_LIB=0xf002 };
static U read_table(U mod,const C *fn,U *table,U bytes,U stride,U cap) {
    if(!mod) return NO_LIB;
    TableFn call=GetProcAddressW(mod,fn);
    if(!call) return NO_API;
    U size=bytes;
    U rc=call(table,&size,0);
    if(rc) return rc;
    if(*table>cap || size<4 || size>bytes || size<4+stride*(*table)) return BAD_LAYOUT;
    return 0;
}
