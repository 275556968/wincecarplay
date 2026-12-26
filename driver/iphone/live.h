#ifdef PASSIVE630
#if defined(CONTROL39) || defined(ND25) || defined(COMBO28) || defined(PAIR46) || defined(MFI55)
#error Passive 6.30 cannot use a control, identity or network transmit path
#endif
#endif
typedef struct {
    volatile U result,stage,io,tx,rx,reads,control,flags;
} Link17;
typedef struct {
    volatile U result,stage,io,tx,rx,reads,body,closed;
} Query18;
// Fixed scalar exchange, no pointers, process addresses or device strings.
#ifdef CFG13
#ifdef MODE19
#ifdef SWITCH20
#ifdef NTB21
#ifdef RX22
#ifdef TRAFFIC24
#ifdef DNS26
#ifdef RECORD27
#ifdef COEX29
#define LIVE_MAP L"CEProbe_A4L_29_coex"
#define OPEN12 0x29554950u
#define DONE12 0x29444e45u
#elif defined(COMBO28)
#define LIVE_MAP L"CEProbe_A4L_28_both"
#define OPEN12 0x28554950u
#define DONE12 0x28444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_27_records"
#define OPEN12 0x27554950u
#define DONE12 0x27444e45u
#endif
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
#else
#define LIVE_MAP L"CEProbe_A4L_26_mdns"
#define OPEN12 0x26554950u
#define DONE12 0x26444e45u
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv; } Dns26;
#endif
#elif defined(ORDER34)
#ifdef RETRY38
#define LIVE_MAP L"CEProbe_A4L_38_nd"
#define OPEN12 0x38554950u
#define DONE12 0x38444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_34_nd"
#define OPEN12 0x34554950u
#define DONE12 0x34444e45u
#endif
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
    volatile U asked,tail,received;
    Dns26 dns;
    volatile U group,unmatched,neighbor;
    volatile U mismatch,qd,an,echo,partial,types,services,invalid;
    volatile U controlBytes,wrongID,wrongQuestion;
    Dns26 control;
    volatile U controlBlocks,controlMs,ready;
#ifdef RETRY38
    volatile U nsSent,nsBlocks;
#endif
} Nd25;
#elif defined(SPLIT33)
#define LIVE_MAP L"CEProbe_A4L_33_nd"
#define OPEN12 0x33554950u
#define DONE12 0x33444e45u
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
    volatile U asked,tail,received;
    Dns26 dns;
    volatile U group,unmatched,neighbor;
    volatile U mismatch,qd,an,echo,partial,types,services,invalid;
    volatile U controlBytes,wrongID,wrongQuestion;
    Dns26 control;
} Nd25;
#elif defined(DETAIL32)
#define LIVE_MAP L"CEProbe_A4L_32_nd"
#define OPEN12 0x32554950u
#define DONE12 0x32444e45u
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
    volatile U asked,tail,received;
    Dns26 dns;
    volatile U group,unmatched,neighbor;
    volatile U mismatch,qd,an,echo,partial,types,services,invalid;
} Nd25;
#elif defined(DIRECT31)
#define LIVE_MAP L"CEProbe_A4L_31_nd"
#define OPEN12 0x31554950u
#define DONE12 0x31444e45u
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
    volatile U asked,tail,received;
    Dns26 dns;
    volatile U group,unmatched,neighbor;
} Nd25;
#elif defined(ASK30)
#define LIVE_MAP L"CEProbe_A4L_30_nd"
#define OPEN12 0x30554950u
#define DONE12 0x30444e45u
typedef struct { volatile U queries,replies,rejected,questions,queryRR,responseRR,goodbye,srv,qTypes,probeTypes,replyTypes; } Dns26;
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
    volatile U asked,tail,received;
    Dns26 dns;
} Nd25;
#elif defined(ND25)
#define LIVE_MAP L"CEProbe_A4L_25_nd"
#define OPEN12 0x25554950u
#define DONE12 0x25444e45u
typedef struct {
    volatile U peer,opened,stage,result,dadBytes,nsBytes,rxBlocks,na,matched,usb,os,ms;
} Nd25;
#elif defined(NET634)
#if defined(NET636)
#define LIVE_MAP L"CEProbe_A4L_636_host"
#define OPEN12 0x84554950u
#define DONE12 0x84444e45u
#elif defined(NET635)
#define LIVE_MAP L"CEProbe_A4L_635_host"
#define OPEN12 0x83554950u
#define DONE12 0x83444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_634_host"
#define OPEN12 0x82554950u
#define DONE12 0x82444e45u
#endif
#elif defined(PASSIVE630)
#define LIVE_MAP L"CEProbe_A4L_630_passive"
#define OPEN12 0x7e554950u
#define DONE12 0x7e444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_24_ipv6"
#define OPEN12 0x24554950u
#define DONE12 0x24444e45u
#endif
typedef struct {
    volatile U blocks,bytes,frames,lastMs,tail,tailUsb,tailOs,layout;
    volatile U ip6,shortIP,zeroSrc,linkSrc,multi,ext,fragment,other;
    volatile U checked,badSum,badBody,linkOK,icmp,udp,tcp,mdns;
    volatile U rs,ra,ns,na,dad,mld,dhcp,firstMs;
#ifdef PASSIVE630
    volatile U tries,timeouts,elapsed,ipv4,arp,synTotal,synRef,synRef7000;
    volatile U synPort7000,firstSynMs,firstSynPort,firstSynRef;
#ifdef NET634
#if defined(NET636)
    volatile U net[14];
#elif defined(NET635)
    volatile U net[12];
#else
    volatile U net[10];
#endif
    volatile U macState;
#endif
#endif
#ifdef DNS26
    Dns26 dns;
#endif
} Traffic24;
#elif defined(PAIR46)
#ifdef NEXT665
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#include "../../net633/link661_fields.h"
#include "../../net633/link662_fields.h"
#include "../../net633/link663_fields.h"
#ifdef NEXT680
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#include "../../net633/screen676_fields.h"
#include "../../net633/cmd678_fields.h"
#include "../../net633/net680_fields.h"
#ifdef NEXT697
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_697_full"
#elif defined(NEXT696)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_696_full"
#elif defined(NEXT695)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_695_full"
#elif defined(NEXT694)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_694_full"
#elif defined(NEXT693)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_693_full"
#elif defined(NEXT692)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_692_full"
#elif defined(NEXT691)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_691_full"
#elif defined(NEXT690)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_690_full"
#elif defined(NEXT689)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_689_full"
#elif defined(NEXT688)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#include "../../net633/net688_fields.h"
#define LIVE_MAP L"CEProbe_A4L_688_full"
#elif defined(NEXT687)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#include "../../net633/net687_fields.h"
#define LIVE_MAP L"CEProbe_A4L_687_full"
#elif defined(NEXT686)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#define LIVE_MAP L"CEProbe_A4L_686_full"
#elif defined(NEXT685)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#define LIVE_MAP L"CEProbe_A4L_685_full"
#elif defined(NEXT684)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#include "../../net633/net684_fields.h"
#define LIVE_MAP L"CEProbe_A4L_684_full"
#elif defined(NEXT683)
#include "../../net633/net682_fields.h"
#include "../../net633/net683_fields.h"
#define LIVE_MAP L"CEProbe_A4L_683_full"
#elif defined(NEXT682)
#include "../../net633/net682_fields.h"
#define LIVE_MAP L"CEProbe_A4L_682_diag"
#elif defined(NEXT681)
#define LIVE_MAP L"CEProbe_A4L_681_touch"
#else
#define LIVE_MAP L"CEProbe_A4L_680_hwvid"
#endif
#ifdef NEXT697
#define OPEN12 0xb2554959u
#define DONE12 0xb2444e4eu
#elif defined(NEXT696)
#define OPEN12 0xb2554958u
#define DONE12 0xb2444e4du
#elif defined(NEXT695)
#define OPEN12 0xb2554957u
#define DONE12 0xb2444e4cu
#elif defined(NEXT694)
#define OPEN12 0xb2554956u
#define DONE12 0xb2444e4bu
#elif defined(NEXT693)
#define OPEN12 0xb2554955u
#define DONE12 0xb2444e4au
#elif defined(NEXT692)
#define OPEN12 0xb2554954u
#define DONE12 0xb2444e49u
#elif defined(NEXT691)
#define OPEN12 0xb2554953u
#define DONE12 0xb2444e48u
#elif defined(NEXT690)
#define OPEN12 0xb2554952u
#define DONE12 0xb2444e47u
#elif defined(NEXT689)
#define OPEN12 0xb2554951u
#define DONE12 0xb2444e46u
#elif defined(NEXT688)
#define OPEN12 0xb2554950u
#define DONE12 0xb2444e45u
#elif defined(NEXT687)
#define OPEN12 0xb1554950u
#define DONE12 0xb1444e45u
#elif defined(NEXT686)
#define OPEN12 0xb0554950u
#define DONE12 0xb0444e45u
#elif defined(NEXT685)
#define OPEN12 0xaf554950u
#define DONE12 0xaf444e45u
#elif defined(NEXT684)
#define OPEN12 0xae554950u
#define DONE12 0xae444e45u
#elif defined(NEXT683)
#define OPEN12 0xad554950u
#define DONE12 0xad444e45u
#else
#define OPEN12 0xac554950u
#define DONE12 0xac444e45u
#endif
#elif defined(NEXT679)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#include "../../net633/screen676_fields.h"
#include "../../net633/cmd678_fields.h"
#define LIVE_MAP L"CEProbe_A4L_679_vidovl"
#define OPEN12 0xab554950u
#define DONE12 0xab444e45u
#elif defined(NEXT678)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#include "../../net633/screen676_fields.h"
#include "../../net633/cmd678_fields.h"
#define LIVE_MAP L"CEProbe_A4L_678_cmdva"
#define OPEN12 0xaa554950u
#define DONE12 0xaa444e45u
#elif defined(NEXT677)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#include "../../net633/screen676_fields.h"
#define LIVE_MAP L"CEProbe_A4L_677_90s"
#define OPEN12 0xaa554950u
#define DONE12 0xaa444e45u
#elif defined(NEXT676)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#include "../../net633/screen676_fields.h"
#define LIVE_MAP L"CEProbe_A4L_676_scrdec"
#define OPEN12 0xaa554950u
#define DONE12 0xaa444e45u
#elif defined(NEXT675)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#include "../../net633/timeline675_fields.h"
#define LIVE_MAP L"CEProbe_A4L_675_timeline"
#define OPEN12 0xaa554950u
#define DONE12 0xaa444e45u
#elif defined(NEXT674)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#include "../../net633/screen674_fields.h"
#define LIVE_MAP L"CEProbe_A4L_674_scrmeta"
#define OPEN12 0xa9554950u
#define DONE12 0xa9444e45u
#elif defined(NEXT673)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#define LIVE_MAP L"CEProbe_A4L_673_fulldup"
#define OPEN12 0xa8554950u
#define DONE12 0xa8444e45u
#elif defined(NEXT672)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#define LIVE_MAP L"CEProbe_A4L_672_p7bkeep"
#define OPEN12 0xa7554950u
#define DONE12 0xa7444e45u
#elif defined(NEXT671)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#define LIVE_MAP L"CEProbe_A4L_671_p7bwrap"
#define OPEN12 0xa6554950u
#define DONE12 0xa6444e45u
#elif defined(NEXT670)
#include "../../net633/postm4_667_fields.h"
#include "../../net633/postm4_670_fields.h"
#define LIVE_MAP L"CEProbe_A4L_670_p7bsap"
#define OPEN12 0xa5554950u
#define DONE12 0xa5444e45u
#elif defined(NEXT669)
#include "../../net633/postm4_667_fields.h"
#define LIVE_MAP L"CEProbe_A4L_669_protoalign"
#define OPEN12 0xa4554950u
#define DONE12 0xa4444e45u
#elif defined(NEXT668)
#include "../../net633/postm4_667_fields.h"
#define LIVE_MAP L"CEProbe_A4L_668_startupstate"
#define OPEN12 0xa3554950u
#define DONE12 0xa3444e45u
#elif defined(NEXT667)
#include "../../net633/postm4_667_fields.h"
#define LIVE_MAP L"CEProbe_A4L_667_m4trace"
#define OPEN12 0xa2554950u
#define DONE12 0xa2444e45u
#elif defined(NEXT666)
#define LIVE_MAP L"CEProbe_A4L_666_starttrace"
#define OPEN12 0xa1554950u
#define DONE12 0xa1444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_665_asyncm3"
#define OPEN12 0xa0554950u
#define DONE12 0xa0444e45u
#endif
#elif defined(NEXT664)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#include "../../net633/link661_fields.h"
#include "../../net633/link662_fields.h"
#include "../../net633/link663_fields.h"
#define LIVE_MAP L"CEProbe_A4L_664_presrp"
#define OPEN12 0x9f554950u
#define DONE12 0x9f444e45u
#elif defined(NEXT663)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#include "../../net633/link661_fields.h"
#include "../../net633/link662_fields.h"
#include "../../net633/link663_fields.h"
#define LIVE_MAP L"CEProbe_A4L_663_postcls"
#define OPEN12 0x9e554950u
#define DONE12 0x9e444e45u
#elif defined(NEXT662)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#include "../../net633/link661_fields.h"
#include "../../net633/link662_fields.h"
#define LIVE_MAP L"CEProbe_A4L_662_synwin"
#define OPEN12 0x9e554950u
#define DONE12 0x9e444e45u
#elif defined(NEXT661)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#include "../../net633/link661_fields.h"
#define LIVE_MAP L"CEProbe_A4L_661_nsdiag"
#define OPEN12 0x9d554950u
#define DONE12 0x9d444e45u
#elif defined(NEXT660)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#include "../../net633/link660_fields.h"
#define LIVE_MAP L"CEProbe_A4L_660_peerfirst"
#define OPEN12 0x9c554950u
#define DONE12 0x9c444e45u
#elif defined(NEXT659)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#define LIVE_MAP L"CEProbe_A4L_659_single0x4301"
#define OPEN12 0x9b554950u
#define DONE12 0x9b444e45u
#elif defined(NEXT658)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#include "../../net633/postm4_658_fields.h"
#define LIVE_MAP L"CEProbe_A4L_658_auth60"
#define OPEN12 0x9a554950u
#define DONE12 0x9a444e45u
#elif defined(NEXT657)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#include "../../net633/postm4_657_fields.h"
#define LIVE_MAP L"CEProbe_A4L_657_livewnd"
#define OPEN12 0x99554950u
#define DONE12 0x99444e45u
#elif defined(NEXT656)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#include "../../net633/postm4_656_fields.h"
#define LIVE_MAP L"CEProbe_A4L_656_postm4"
#define OPEN12 0x98554950u
#define DONE12 0x98444e45u
#elif defined(NEXT655)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#include "../../net633/verify655_fields.h"
#define LIVE_MAP L"CEProbe_A4L_655_verify"
#define OPEN12 0x97554950u
#define DONE12 0x97444e45u
#elif defined(NEXT654)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#include "../../net633/events654_fields.h"
#define LIVE_MAP L"CEProbe_A4L_654_events"
#define OPEN12 0x96554950u
#define DONE12 0x96444e45u
#elif defined(NEXT653)
#include "../../net633/first652_fields.h"
#include "../../net633/delivery653_fields.h"
#define LIVE_MAP L"CEProbe_A4L_653_delivery"
#define OPEN12 0x95554950u
#define DONE12 0x95444e45u
#elif defined(NEXT652)
#include "../../net633/first652_fields.h"
#define LIVE_MAP L"CEProbe_A4L_652_firstdata"
#define OPEN12 0x94554950u
#define DONE12 0x94444e45u
#elif defined(NEXT651)
#define LIVE_MAP L"CEProbe_A4L_651_m4mfi"
#define OPEN12 0x93554950u
#define DONE12 0x93444e45u
#elif defined(NEXT650)
#define LIVE_MAP L"CEProbe_A4L_650_ndseed"
#define OPEN12 0x92554950u
#define DONE12 0x92444e45u
#elif defined(NEXT649)
#define LIVE_MAP L"CEProbe_A4L_649_pairsetup"
#define OPEN12 0x91554950u
#define DONE12 0x91444e45u
#elif defined(NEXT648)
#define LIVE_MAP L"CEProbe_A4L_648_postacc"
#define OPEN12 0x90554950u
#define DONE12 0x90444e45u
#elif defined(NEXT647)
#define LIVE_MAP L"CEProbe_A4L_647_fe80v4"
#define OPEN12 0x8f554950u
#define DONE12 0x8f444e45u
#elif defined(NEXT646)
#define LIVE_MAP L"CEProbe_A4L_646_ncmctl"
#define OPEN12 0x8e554950u
#define DONE12 0x8e444e45u
#elif defined(NEXT645)
#define LIVE_MAP L"CEProbe_A4L_645_sched"
#define OPEN12 0x8d554950u
#define DONE12 0x8d444e45u
#elif defined(NEXT644)
#define LIVE_MAP L"CEProbe_A4L_644_cfg6"
#define OPEN12 0x8c554950u
#define DONE12 0x8c444e45u
#elif defined(NEXT643)
#define LIVE_MAP L"CEProbe_A4L_643_timing"
#define OPEN12 0x8b554950u
#define DONE12 0x8b444e45u
#elif defined(NEXT642)
#define LIVE_MAP L"CEProbe_A4L_642_timing"
#define OPEN12 0x8a554950u
#define DONE12 0x8a444e45u
#elif defined(NEXT641)
#define LIVE_MAP L"CEProbe_A4L_641_timing"
#define OPEN12 0x89554950u
#define DONE12 0x89444e45u
#elif defined(NEXT640)
#define LIVE_MAP L"CEProbe_A4L_640_timing"
#define OPEN12 0x88554950u
#define DONE12 0x88444e45u
#elif defined(NEXT637)
#define LIVE_MAP L"CEProbe_A4L_637_merge"
#define OPEN12 0x87554950u
#define DONE12 0x87444e45u
#elif defined(NEXT629)
#define LIVE_MAP L"CEProbe_A4L_629_borrow"
#define OPEN12 0x7d554950u
#define DONE12 0x7d444e45u
#elif defined(NEXT628)
#define LIVE_MAP L"CEProbe_A4L_628_net3"
#define OPEN12 0x7c554950u
#define DONE12 0x7c444e45u
#elif defined(NEXT627)
#define LIVE_MAP L"CEProbe_A4L_627_ready"
#define OPEN12 0x7b554950u
#define DONE12 0x7b444e45u
#elif defined(NEXT626)
#define LIVE_MAP L"CEProbe_A4L_626_reply"
#define OPEN12 0x7a554950u
#define DONE12 0x7a444e45u
#elif defined(NEXT625)
#define LIVE_MAP L"CEProbe_A4L_625_reply"
#define OPEN12 0x79554950u
#define DONE12 0x79444e45u
#elif defined(NEXT624)
#define LIVE_MAP L"CEProbe_A4L_624_reply"
#define OPEN12 0x78554950u
#define DONE12 0x78444e45u
#elif defined(NEXT623)
#define LIVE_MAP L"CEProbe_A4L_623_reply"
#define OPEN12 0x77554950u
#define DONE12 0x77444e45u
#elif defined(NEXT622)
#define LIVE_MAP L"CEProbe_A4L_622_reply"
#define OPEN12 0x76554950u
#define DONE12 0x76444e45u
#elif defined(NEXT621)
#define LIVE_MAP L"CEProbe_A4L_621_reply"
#define OPEN12 0x75554950u
#define DONE12 0x75444e45u
#elif defined(NEXT620)
#define LIVE_MAP L"CEProbe_A4L_620_source"
#define OPEN12 0x74554950u
#define DONE12 0x74444e45u
#elif defined(NEXT619)
#define LIVE_MAP L"CEProbe_A4L_619_mac"
#define OPEN12 0x73554950u
#define DONE12 0x73444e45u
#elif defined(NEXT618)
#define LIVE_MAP L"CEProbe_A4L_618_uif"
#define OPEN12 0x72554950u
#define DONE12 0x72444e45u
#elif defined(NEXT617)
#define LIVE_MAP L"CEProbe_A4L_617_ab"
#define OPEN12 0x71554950u
#define DONE12 0x71444e45u
#elif defined(NEXT616)
#define LIVE_MAP L"CEProbe_A4L_616_pipe"
#define OPEN12 0x70554950u
#define DONE12 0x70444e45u
#elif defined(NEXT615)
#define LIVE_MAP L"CEProbe_A4L_615_ncm3"
#define OPEN12 0x6f554950u
#define DONE12 0x6f444e45u
#elif defined(NEXT614)
#define LIVE_MAP L"CEProbe_A4L_614_rtsp"
#define OPEN12 0x6e554950u
#define DONE12 0x6e444e45u
#elif defined(NEXT613)
#define LIVE_MAP L"CEProbe_A4L_613_timer"
#define OPEN12 0x6d554950u
#define DONE12 0x6d444e45u
#elif defined(NEXT612)
#define LIVE_MAP L"CEProbe_A4L_612_retry"
#define OPEN12 0x6c554950u
#define DONE12 0x6c444e45u
#elif defined(NEXT611)
#define LIVE_MAP L"CEProbe_A4L_611_nafix"
#define OPEN12 0x6b554950u
#define DONE12 0x6b444e45u
#elif defined(NEXT610)
#define LIVE_MAP L"CEProbe_A4L_610_ping"
#define OPEN12 0x6a554950u
#define DONE12 0x6a444e45u
#elif defined(NEXT69)
#define LIVE_MAP L"CEProbe_A4L_69_ann"
#define OPEN12 0x69554950u
#define DONE12 0x69444e45u
#elif defined(NEXT68)
#define LIVE_MAP L"CEProbe_A4L_68_serv"
#define OPEN12 0x68554950u
#define DONE12 0x68444e45u
#elif defined(NEXT67)
#define LIVE_MAP L"CEProbe_A4L_67_bonjour"
#define OPEN12 0x67554950u
#define DONE12 0x67444e45u
#elif defined(NEXT66)
#define LIVE_MAP L"CEProbe_A4L_66_mdns"
#define OPEN12 0x66554950u
#define DONE12 0x66444e45u
#elif defined(NEXT65)
#define LIVE_MAP L"CEProbe_A4L_65_ncm"
#define OPEN12 0x65554950u
#define DONE12 0x65444e45u
#elif defined(NEXT64)
#define LIVE_MAP L"CEProbe_A4L_64_start"
#define OPEN12 0x64554950u
#define DONE12 0x64444e45u
#elif defined(NEXT63)
#define LIVE_MAP L"CEProbe_A4L_63_trace"
#define OPEN12 0x63554950u
#define DONE12 0x63444e45u
#elif defined(NEXT62)
#define LIVE_MAP L"CEProbe_A4L_62_avail"
#define OPEN12 0x62554950u
#define DONE12 0x62444e45u
#elif defined(NEXT61)
#define LIVE_MAP L"CEProbe_A4L_61_reject"
#define OPEN12 0x61554950u
#define DONE12 0x61444e45u
#elif defined(NEXT60)
#define LIVE_MAP L"CEProbe_A4L_60_post"
#define OPEN12 0x60554950u
#define DONE12 0x60444e45u
#elif defined(V1AUTH59)
#define LIVE_MAP L"CEProbe_A4L_59_auth"
#define OPEN12 0x59554950u
#define DONE12 0x59444e45u
#elif defined(V158)
#if defined(MFI55) || !defined(POWER57)
#error "5.8 is a receive-only control session probe with the 5.7 report layout"
#endif
#define CONTROL_VERSION58 1
#define LIVE_MAP L"CEProbe_A4L_58_v1"
#define OPEN12 0x58554950u
#define DONE12 0x58444e45u
#elif defined(POWER57)
#define LIVE_MAP L"CEProbe_A4L_57_power"
#define OPEN12 0x57554950u
#define DONE12 0x57444e45u
#elif defined(CAPS56)
#define LIVE_MAP L"CEProbe_A4L_56_caps"
#define OPEN12 0x56554950u
#define DONE12 0x56444e45u
#elif defined(MFI55)
#define LIVE_MAP L"CEProbe_A4L_55_mfi"
#define OPEN12 0x35554950u
#define DONE12 0x35444e45u
#elif defined(POST54)
#define LIVE_MAP L"CEProbe_A4L_54_post"
#define OPEN12 0x54554950u
#define DONE12 0x54444e45u
#elif defined(INIT53)
#define LIVE_MAP L"CEProbe_A4L_53_init"
#define OPEN12 0x53554950u
#define DONE12 0x53444e45u
#elif defined(DESC52)
#define LIVE_MAP L"CEProbe_A4L_52_desc"
#define OPEN12 0x52554950u
#define DONE12 0x52444e45u
#elif defined(IDENT51)
#define LIVE_MAP L"CEProbe_A4L_51_ident"
#define OPEN12 0x51554950u
#define DONE12 0x51444e45u
#elif defined(CSM50)
#define LIVE_MAP L"CEProbe_A4L_50_csm"
#define OPEN12 0x50554950u
#define DONE12 0x50444e45u
#elif defined(ISYN49)
#define LIVE_MAP L"CEProbe_A4L_49_isyn"
#define OPEN12 0x49554950u
#define DONE12 0x49444e45u
#elif defined(KTLS48)
#define LIVE_MAP L"CEProbe_A4L_48_ktls"
#define OPEN12 0x48554950u
#define DONE12 0x48444e45u
#elif defined(KIT47)
#define LIVE_MAP L"CEProbe_A4L_47_kit"
#define OPEN12 0x47554950u
#define DONE12 0x47444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_46_pair"
#define OPEN12 0x46554950u
#define DONE12 0x46444e45u
#endif
typedef struct {
    volatile U result,stage;
    volatile U preValid,devPubFmt,devPubBits,devDerLen;
    volatile U pairAttempts,pendingCount,lockedCount,pairMs,remoteErr;
    volatile U startSessMs,enableSsl,sessIdLen;
    volatile U tlsErr,tlsVer,tlsSuite,tlsMs,peerKeyMatch,tlsClosed;
    volatile U encQueryOk,encQueryBody,stopSessOk,dllWiped;
    volatile U muxConnCount,txTotal,rxTotal,muxReads,partialAcks;
#ifdef MFI55
    volatile U authResult,authCert,authChallenge,authSignature;
    volatile U authTurns,authIo,authErr,authMs;
#endif
#ifdef NEXT60
    volatile U postResult,postStart,postKind,postLen;
    volatile U postIdResult,postIdKind,postIdLen,postAfterKind;
    volatile U postAfterLen,postMs,postIO;
#endif
#ifdef NEXT61
    volatile U postRejectMask,postRejectOther;
#endif
#ifdef NEXT62
    volatile U powerResult,subSent,subIO,availWired,availIdLen;
#endif
#ifdef NEXT63
#if defined(NEXT625) || defined(NEXT626)
    volatile U postSeqCount,postSeqKind[16],postSeqLen[16],postLastKind,postLastLen;
#else
    volatile U postSeqCount,postSeqKind[8],postSeqLen[8],postLastKind,postLastLen;
#endif
#endif
#ifdef NEXT64
    volatile U startResult,startLen,startMs,startIO,startSeqCount;
    volatile U startSeqKind[4],startSeqLen[4];
#endif
#ifdef NEXT65
    volatile U ncmOpen,ncmBlocks,ncmFrames,ncmNs,ncmNa,ncmSyn,ncmMs,ncmErr;
#endif
#ifdef NEXT66
    volatile U ncmMdns,ncmMdnsQuery,ncmMdnsReply,ncmUdpOther,ncmTcpOther,ncmIcmpOther;
#endif
#ifdef NEXT67
    volatile U ncmMdnsAirplay,ncmMdnsRaop,ncmMdnsOtherName;
    volatile U ncmMdnsPtrQ,ncmMdnsSrvQ,ncmMdnsTxtQ,ncmMdnsAaaaQ,ncmMdnsOtherQ;
#endif
#ifdef NEXT68
    volatile U ncmMdnsServices,ncmMdnsCarplayCtrl,ncmMdnsCompanion;
    volatile U ncmMdnsNameLen,ncmMdnsNameHash;
#endif
#ifdef NEXT69
    volatile U ncmMdnsAnnounce;
#endif
#ifdef NEXT610
    volatile U ncmPeer,ncmProbeSent,ncmPeerNa,ncmEchoReply;
#endif
#ifdef NEXT612
    volatile U ncmStartRetry;
#endif
#ifdef NEXT614
    volatile U ncmTcpSynAck,ncmTcpEstablished,ncmRtspInfo,ncmTcpData;
#endif
#ifdef NEXT616
    volatile U ncmNextMethod,ncmNextPath,ncmNextLen;
#endif
#ifdef NEXT637
    volatile U lwMacState,lwSyn7000,lwAccepted,lwBytes,lwClosed,lwErrors;
    volatile U lwRxBlocks,lwStartRetry,lwStage,lwErr,lwMs,lwReserved;
    volatile U lwRxPad,lwRxMulti,lwMaxFrame,lwTail,lwTailNZ,lwFeedErr,lwTx;
    volatile U lwTailSamples,lwTailZero,lwTailPrint,lwTailNonAscii,lwTailRunZero;
    volatile U lwFrIPv6,lwFrUDP,lwFrTCP,lwFrICMP6,lwFrOther,lwFrNonIP;
    volatile U lwFrMDNS,lwFrMLD,lwFrNS,lwFrNA,lwFrRA,lwFrRS;
    volatile U lwMdQuery,lwMdReply,lwMdQAirplay,lwMdQRaop,lwMdQSvc,lwMdQOther,lwMdOther;
    volatile U lwMdOLabLen,lwMdOLabCnt,lwMdOUnderscore,lwMdOAlpha,lwMdOOtherChar;
    volatile U lwFrOtherNHHop,lwFrOtherNHOpt,lwFrOtherNHFrag,lwFrOtherNHOther,lwFrOtherNHLast;
    volatile U lwFrExtWalked,lwFrExtUDP,lwFrExtTCP,lwFrExtICMP6,lwFrExtOther,lwFrExtBad;
    volatile U lwMdQCompanion,lwMdQCtrl,lwMdQCarplay,lwMdQRemoted,lwMdQMobdev;
    volatile U lwClQuery,lwClReply;
    volatile U lwQueued,lwSubmitted,lwFull,lwShortWrite,lwWriteError,lwCancelled;
    volatile U lwNonFirst,lwFragHead,lwUnclassified,lwOtherAddr,lwOtherPort;
    volatile U lwSaFull,lwNsFull,lwNaFull;
    volatile U lwPhoneSeen,lwNsSent,lwNaMatch;
#endif
#ifdef NEXT617
    // Only ncmMode is input (1=A, 2=B); set before publishing OPEN12.
    volatile U ncmMode,ncmUif,ncmCtrlIf,ncmDataIf;
    volatile U ncmMacRead,ncmIdMatch,ncmInTimeout,ncmOutTimeout;
    volatile U ncmOutOk,ncmFirstOutMs,ncmFirstFrameMs,ncmRestore;
    volatile U ncmInTry,ncmOutTry,ncmStage,ncmMacCtrlIf;
#ifdef NEXT619
    volatile U mac2State,mac4State,macRelation;
#ifdef NEXT621
    volatile U nsOk,echoOk,naSeen,echoSeen,naMs,echoMs,peerIpChanges,peerMacChanges;
#ifdef NEXT623
    volatile U obs[8];
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
    volatile U rr[10];
#endif
#ifdef NEXT626
    volatile U rn[24];
    volatile U rnLen[8],rnHash[8],rnPtr[8],rnPtrZ[8],rnSrv[8],rnSrvZ[8];
    volatile U rnMiss;
#endif
#ifdef NEXT627
    volatile U ncmLinkReadyMs,ncmFirstStartMs,ncmStartCount;
    volatile U ncmFirstNsMs,ncmFirstPeerNaMs;
    volatile U ncmSynAny,ncmFirstSynMs,ncmFirstSynPort;
    volatile U ncmFirstDataMs,ncmFirstInfoMs;
    volatile U ncmMuxCount,ncmMuxOverflow;
    volatile U ncmMuxKind[16],ncmMuxLen[16];
#endif
#ifdef NEXT628
    volatile U ncmStartAgainMs,ncmFirstSynLocal;
    volatile U ncmIpv4,ncmArp,ncmRs,ncmRa,ncmMld,ncmDhcp6;
#endif
#endif
#endif
#endif
#endif
} Pair46Stat;
#ifdef NEXT640
#ifdef NEXT666
#include "trace666.h"
#endif
#ifdef NEXT668
#include "trace668.h"
#endif
/* 6.40 append-only diagnostics. Times are ms from post60() entry. */
typedef struct {
    volatile U origin,flags,ready;
    volatile U bootMs,readyMs,startAtMs,startDoneMs,pumpMs,inMs;
    volatile U rxMs,outFullMs,nsMs,frNsMs,naSeenMs,naMatchMs,synMs,saMs;
    volatile U acceptedMs,dataMs,closedMs,preFirstMs,preIdMs;
    volatile U preSeqMs[16];
    volatile U poll,pollMsg,pollTimeout,pollError,pollStored,pollMore;
    volatile U ctlMs[4],ctlKind[4],ctlLen[4];
    volatile U lastPump,maxGap,pumpCalls,inSubmits;
    volatile U ndState,ndSeen,ndChanges,ndQueued;
    volatile U dstAny,dstTCP,dst7000,dstUDP,dstICMP6;
#ifdef NEXT645
    volatile U schedArmedAtStart,schedServiced,schedInArmedMs,schedMaxNoInMs;
    volatile U schedOutToCancel,schedOutStopCancel,schedInToCancel,schedInStopCancel;
    volatile U schedMaxOutWaitMs,schedPollMs,schedMaxPollMs;
    volatile U schedNoInSince,schedLastCheck,schedWasArmed;
#endif
#ifdef NEXT646
    volatile U ncm646SetInputTry,ncm646SetInputOk,ncm646SetInputErr;
    volatile U ncm646SetFilterTry,ncm646SetFilterOk,ncm646SetFilterErr;
    volatile U ncm646IntOpen,ncm646IntSubmits,ncm646IntEvents;
    volatile U ncm646LinkUp,ncm646LinkUpMs,ncm646SpeedEvents,ncm646Restate;
#endif
#ifdef NEXT647
    volatile U n647FirstEth,n647Arp,n647Ipv4,n647OtherEth;
    volatile U n647V4Udp,n647V4Tcp,n647V4Syn,n647V4Syn7000,n647V4Icmp,n647V4Dhcp,n647V4Mdns;
#endif
#ifdef NEXT648
    volatile U n648LastRxMs,n648LastRxBlocks,n648PostAccBlocks,n648PostAccV6,n648PostAccNonIP,n648PostAccTx;
    volatile U n648TcpFlags,n648TcpMaxPay,n648FragProto,n648TcpState,n648FirstMethod,n648FirstPath;
#endif
#ifdef NEXT649
    volatile U n649ReqCount,n649M1Flags,n649M1Len,n649M2Sent,n649M3Seen,n649M3Ok,n649M4Sent;
    volatile U n649M5Seen,n649M5DecOk,n649M6Sent,n649PvSeen,n649PvM1Len,n649LastErr,n649StageMs;
#endif
#ifdef NEXT651
    volatile U n651M1Method,n651M4MfiSent,n651M4Len,n651M4MfiErr,n651PostM4Bytes,n651PostM4First;
#endif
#ifdef NEXT652
    volatile U first652[FIRST652_COUNT];
#endif
#ifdef NEXT653
    volatile U delivery653[DELIVERY653_COUNT];
#endif
#ifdef NEXT654
    volatile U events654[EVENTS654_COUNT];
#endif
#ifdef NEXT655
    volatile U verify655[VERIFY655_COUNT];
#endif
#ifdef NEXT656
    volatile U postm4_656[POSTM4_656_COUNT];
#endif
#ifdef NEXT657
    volatile U postm4_657[POSTM4_657_COUNT];
#endif
#ifdef NEXT658
    volatile U postm4_658[POSTM4_658_COUNT];
#endif
#ifdef NEXT660
    volatile U link660[LINK660_COUNT];
#endif
#ifdef NEXT661
    volatile U link661[LINK661_COUNT];
#endif
#ifdef NEXT662
    volatile U link662[LINK662_COUNT];
#endif
#ifdef NEXT663
    volatile U link663[LINK663_COUNT];
#endif
#ifdef NEXT666
    Trace666 trace666;
#endif
#ifdef NEXT667
    volatile U postm4_667[POSTM4_667_COUNT];
#endif
#ifdef NEXT668
    Trace668 trace668;
#endif
#ifdef NEXT670
    volatile U postm4_670[POSTM4_670_COUNT];
#endif
#ifdef NEXT674
    volatile U screen674[SCREEN674_COUNT];
#endif
#ifdef NEXT675
    volatile U timeline675[TIMELINE675_COUNT];
#endif
#ifdef NEXT676
    volatile U screen676[SCREEN676_COUNT];
#endif
#ifdef NEXT678
    volatile U cmd678[CMD678_COUNT];
#endif
#ifdef NEXT680
    volatile U net680[NET680_COUNT];
#endif
#ifdef NEXT682
    volatile U net682[NET682_COUNT];
#endif
#ifdef NEXT683
    volatile U net683[NET683_COUNT];
#endif
#ifdef NEXT684
    volatile U net684[NET684_COUNT];
#endif
#ifdef NEXT687
    volatile U net687[NET687_COUNT];
#endif
#ifdef NEXT688
    volatile U net688[NET688_COUNT];
#endif
} Timing640Stat;
#endif
typedef struct {
    volatile U ready;
    U rootBits,rootMs,hostMs,prepCertMs,provErr;
    U rootDerLen,hostDerLen;
    U plen,qlen,dpLen,dqLen,iqLen;
    U nlen,elen;
    B rootPriv[640],rootPub[260];
    B rootDer[1024],hostDer[1024];
    B hostId[40],systemBuid[40],tlsSeed[64];
#ifdef MFI55
    volatile U authReady,authErr,authCertLen;
    B authCert[4096];
    B authKey[32];
#ifdef NEXT670
    volatile U authP7bLen;
    B authP7b[4096];
#endif
#endif
#ifdef NEXT684
    U pair684Cached,devPubFmt684,devPubDerLen684,devDerLen684;
    B devPubDer684[512];
#endif
#ifdef NEXT692
#define PAIR692_MAX_PHONES 8u
    U phoneCount692;
    struct {
        U devPubFmt,devPubDerLen,devDerLen;
        B hostId[40],systemBuid[40];
        B devPubDer[512];
    } phones692[PAIR692_MAX_PHONES];
#endif
} Pair46Pre;
#ifdef NEXT684
typedef struct {
    volatile U ready,devPubFmt,devPubDerLen,devDerLen;
    B devPubDer[512];
#ifdef NEXT692
    B hostId[40],systemBuid[40];
#endif
} Pair684Out;
#endif
#elif defined(PUBLIC40)
#define LIVE_MAP L"CEProbe_A4L_40_public"
#define OPEN12 0x40554950u
#define DONE12 0x40444e45u
#elif defined(FLOW44)
#define LIVE_MAP L"CEProbe_A4L_44_flow"
#define OPEN12 0x44554950u
#define DONE12 0x44444e45u
#elif defined(CONTROL39)
#define LIVE_MAP L"CEProbe_A4L_39_wired"
#define OPEN12 0x39554950u
#define DONE12 0x39444e45u
#elif defined(WAIT23)
#define LIVE_MAP L"CEProbe_A4L_23_wait"
#define OPEN12 0x23554950u
#define DONE12 0x23444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_22_rx"
#define OPEN12 0x22554950u
#define DONE12 0x22444e45u
#endif
typedef struct {
    volatile U result,stage,before,active,pipe,count,usb,os,ntb,frames,ipv6,ipv4,restore,after;
} Rx22;
#else
#define LIVE_MAP L"CEProbe_A4L_21_ntb"
#define OPEN12 0x21554950u
#define DONE12 0x21444e45u
#endif
typedef struct {
    volatile U control,notify,data,alt,bulkIn,bulkOut,inSize,outSize,slave,iad,association,version,caps;
} Port21;
typedef struct { volatile U value,count; Port21 ports[2]; } Config21;
typedef struct { volatile U result,usb,os,count,fields[12]; } Ntb21;
#else
#define LIVE_MAP L"CEProbe_A4L_20_ncm"
#define OPEN12 0x20554950u
#define DONE12 0x20444e45u
#endif
#else
#define LIVE_MAP L"CEProbe_A4L_19_mode"
#define OPEN12 0x19554950u
#define DONE12 0x19444e45u
#endif
typedef struct { volatile U value,length,interfaces,features; } Config19;
typedef struct {
    volatile U result,op,index,count,usb,os,cleanup,stop,reply[4];
    Config19 rows[8];
} Mode19;
#elif defined(HELLO16)
#ifdef LINK17
#ifdef TYPE18
#define LIVE_MAP L"CEProbe_A4L_18_type"
#define OPEN12 0x18554950u
#define DONE12 0x18444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_17_link"
#define OPEN12 0x17554950u
#define DONE12 0x17444e45u
#endif
#else
#define LIVE_MAP L"CEProbe_A4L_16_version"
#define OPEN12 0x16554950u
#define DONE12 0x16444e45u
#endif
typedef struct {
    volatile U result,epBytes,inAddr,outAddr,packet,tx,rx,usbError,osError,major,minor,cleanup,stop;
} Hello16;
#elif defined(ROUTE15)
#define LIVE_MAP L"CEProbe_A4L_15_mux"
#define OPEN12 0x15554950u
#define DONE12 0x15444e45u
#elif defined(MATCH14)
#define LIVE_MAP L"CEProbe_A4L_14_interface"
#define OPEN12 0x14554950u
#define DONE12 0x14444e45u
#else
#define LIVE_MAP L"CEProbe_A4L_13_cached_cfg"
#define OPEN12 0x13554950u
#define DONE12 0x13444e45u
#endif
typedef struct {
    volatile U bytes,result,length,type,number,alternate,endpoints,cls,sub,protocol;
} Function13;
#else
#define LIVE_MAP L"CEProbe_A4L_12_cached_cfg"
#define OPEN12 0x12554950u
#define DONE12 0x12444e45u
#endif
typedef struct {
    volatile U gate,step,apiBytes,deviceBytes,configBytes;
    volatile U status,configs,deviceClass,config,interfaces,total,net;
#ifdef CFG13
    volatile U headerLen,headerType,profile,lookup,altMask;
#ifdef ROUTE15
    Function13 functions[8];
#ifdef MODE19
    Mode19 mode;
#endif
#ifdef HELLO16
    Hello16 hello;
#ifdef LINK17
    Link17 link;
#ifdef TYPE18
    Query18 query;
#endif
#endif
#endif
#else
    Function13 functions[5];
#endif
#ifdef MATCH14
    volatile U boundSize,boundKind,boundNumber,boundAlt,cacheMask;
#endif
#endif
} Snapshot;
#ifdef SWITCH20
// Each callback owns a separate slot. No device pointers survive a callback.
typedef struct {
    volatile U control,interrupt,data,alt,bulkIn,bulkOut,inSize,outSize;
} Net20;
typedef struct {
    Snapshot first,after;
    volatile U attempted,code,reply,count,usb,os;
    Net20 network[8];
#ifdef NTB21
    volatile U prefStage,prefError,prefWait;
    Config21 detail[2];
    Ntb21 ntb[2];
#ifdef RX22
    Rx22 rx[2];
#ifdef WAIT23
    volatile U portMs[2],inMs[2];
#ifdef TRAFFIC24
    Traffic24 traffic[2];
#ifdef ND25
    Nd25 nd;
#endif
#endif
#endif
#endif
#endif
#ifdef COMBO28
    volatile U muxResult,muxStage,muxTX,muxRX,muxUSB,muxOS,muxMajor,muxMinor;
#endif
#ifdef COEX29
    volatile U preChecked,postChecked,postBlocks,muxMs;
#endif
#ifdef CONTROL39
    Link17 link;
    Query18 query;
    volatile U controlMs,controlUSB,controlOS;
#ifdef PUBLIC40
    volatile U keyFormat,keyBits;
#elif defined(FLOW44)
    volatile U replies,firstBody,segments,partialAcks;
#elif defined(PAIR46)
    Pair46Stat pair;
    Pair46Pre pairPre;
#ifdef KIT47
    volatile U kitSent,kitResult,kitSSL,kitBytes,kitMs;
#ifdef KTLS48
    volatile U svcResult,svcConnected,svcVersion,svcSuite,svcPeer,svcTlsClosed;
    volatile U svcClosed,svcError,svcIO,svcMs,svcDeferred;
#ifdef ISYN49
    volatile U synResult,synSent,synMarker,synBytes,synValid,synAck;
    volatile U synWindow,synLimit,synSessions,synControl,synIO,synMs;
#ifdef CSM50
    volatile U cmResult,cmKind,cmLen,cmBytes,cmFrames,cmAckOnly,cmRepeat,cmIO,cmMs;
#ifdef IDENT51
    volatile U idResult,idSent,idTx,idRx,idLen,idFrames,idAcks,idMask,idOther,idIO,idMs;
    volatile U idFollow,idRejectCaps;
#ifdef CAPS56
    volatile U idCancel,idCancelIO,idSentReject;
#ifdef POWER57
    volatile U idPowerCheck;
#ifdef V158
    volatile U cmRequest;
#endif
#endif
#endif
#endif
#endif
#endif
#ifdef NEXT640
    Timing640Stat timing640;
#endif
#ifdef NEXT684
    Pair684Out pairOut684;
    volatile U pairFastTry684,pairFastOk684,pairFallback684,pairOutSet684;
#endif
#ifdef NEXT687
    volatile U usbAcceptFlags687;
#endif
#ifdef NEXT688
    volatile U directCfg6_688;
#endif
#endif
#endif
#endif
#endif
} Session20;
#ifdef NEXT688
#ifdef NEXT692
_Static_assert(NET688_COUNT==10 && NET687_COUNT==10 && sizeof(Pair684Out)==608 && sizeof(Session20)==27584,"6.92 session layout");
#else
_Static_assert(NET688_COUNT==10 && NET687_COUNT==10 && sizeof(Pair684Out)==528 && sizeof(Session20)==22668,"6.88 session layout");
#endif
static inline void pair684_stats(Session20 *s) {
    volatile U *n=s->timing640.net684;
    n[N684_PairFastTry]=s->pairFastTry684;
    n[N684_PairFastOk]=s->pairFastOk684;
    n[N684_PairFallback]=s->pairFallback684;
    if(s->pairOutSet684 || s->pairOut684.ready) n[N684_Flags]|=N684_F_PAIR_OUT_SET;
}
#elif defined(NEXT687)
_Static_assert(NET687_COUNT==10 && sizeof(Pair684Out)==528 && sizeof(Session20)==22624,"6.87 session layout");
static inline void pair684_stats(Session20 *s) {
    volatile U *n=s->timing640.net684;
    n[N684_PairFastTry]=s->pairFastTry684;
    n[N684_PairFastOk]=s->pairFastOk684;
    n[N684_PairFallback]=s->pairFallback684;
    if(s->pairOutSet684 || s->pairOut684.ready) n[N684_Flags]|=N684_F_PAIR_OUT_SET;
}
#elif defined(NEXT684)
_Static_assert(NET684_COUNT==9 && sizeof(Pair684Out)==528 && sizeof(Session20)==22580,"6.84 session layout");
/* The second callback owns s->after, not the base of Session20. */
static inline void pair684_stats(Session20 *s) {
    volatile U *n=s->timing640.net684;
    n[N684_PairFastTry]=s->pairFastTry684;
    n[N684_PairFastOk]=s->pairFastOk684;
    n[N684_PairFallback]=s->pairFallback684;
    if(s->pairOutSet684 || s->pairOut684.ready) n[N684_Flags]|=N684_F_PAIR_OUT_SET;
}
#elif defined(NEXT683)
_Static_assert(NET683_COUNT==18 && sizeof(Session20)==21472,"6.83 session layout");
#elif defined(NEXT682)
_Static_assert(NET682_COUNT==22 && sizeof(Session20)==21400,"6.82 session layout");
#elif defined(NEXT680)
_Static_assert(NET680_COUNT==10 && sizeof(Session20)==21312,"6.80 session layout");
#elif defined(NEXT678)
_Static_assert(CMD678_COUNT==10 && sizeof(Session20)==21272,"6.78 session layout");
#elif defined(NEXT676)
_Static_assert(SCREEN676_COUNT==20 && sizeof(Session20)==21232,"6.76 session layout");
#elif defined(NEXT675)
_Static_assert(TIMELINE675_COUNT==22 && sizeof(Session20)==21152,"6.75 session layout");
#elif defined(NEXT674)
_Static_assert(SCREEN674_COUNT==29 && sizeof(Session20)==21064,"6.74 session layout");
#elif defined(NEXT670)
_Static_assert(POSTM4_670_COUNT==16 && sizeof(Session20)==20948,"6.70 session layout");
#elif defined(NEXT669)
_Static_assert(POSTM4_667_COUNT==37 && sizeof(Session20)==16784,"6.69 session layout");
#elif defined(NEXT668)
_Static_assert(POSTM4_667_COUNT==37 && sizeof(Session20)==16784,"6.68 session layout");
#elif defined(NEXT667)
_Static_assert(POSTM4_667_COUNT==37 && sizeof(Session20)==16248,"6.67 session layout");
#elif defined(NEXT666)
_Static_assert(LINK663_COUNT==16 && sizeof(Session20)==16100,"6.66 session layout");
#elif defined(NEXT663)
_Static_assert(LINK663_COUNT==16 && sizeof(Session20)==12708,"6.63 session layout");
#elif defined(NEXT662)
_Static_assert(LINK662_COUNT==16 && sizeof(Session20)==12644,"6.62 session layout");
#elif defined(NEXT661)
_Static_assert(LINK661_COUNT==20 && sizeof(Session20)==12580,"6.61 session layout");
#elif defined(NEXT660)
_Static_assert(LINK660_COUNT==28 && sizeof(Session20)==12500,"6.60 session layout");
#elif defined(NEXT658)
_Static_assert(POSTM4_658_COUNT==12 && sizeof(Session20)==12388,"6.58 session layout");
#elif defined(NEXT657)
_Static_assert(POSTM4_657_COUNT==24 && sizeof(Session20)==12340,"6.57 session layout");
#elif defined(NEXT656)
_Static_assert(POSTM4_656_COUNT==24 && sizeof(Session20)==12244,"6.56 session layout");
#elif defined(NEXT655)
_Static_assert(VERIFY655_COUNT==28 && sizeof(Session20)==12148,"6.55 session layout");
#elif defined(NEXT654)
_Static_assert(EVENTS654_COUNT==36 && sizeof(Session20)==12036,"6.54 session layout");
#elif defined(NEXT653)
_Static_assert(FIRST652_COUNT==33 && DELIVERY653_COUNT==30 && sizeof(Session20)==11892,"6.53 session layout");
#elif defined(NEXT652)
_Static_assert(FIRST652_COUNT==33 && sizeof(Session20)==11772,"6.52 session layout");
#elif defined(NEXT651)
_Static_assert(sizeof(Session20)==11640,"6.51 session layout");
#elif defined(NEXT649)
_Static_assert(sizeof(Session20)==11616,"6.49 session layout");
#elif defined(NEXT648)
_Static_assert(sizeof(Session20)==11560,"6.48 session layout");
#elif defined(NEXT647)
_Static_assert(sizeof(Session20)==11512,"6.47 session layout");
#elif defined(NEXT646)
_Static_assert(sizeof(Session20)==11468,"6.46 session layout");
#elif defined(NEXT645)
_Static_assert(sizeof(Session20)==11416,"6.45 session layout");
#elif defined(NEXT640)
_Static_assert(sizeof(Session20)==11360,"6.40 session layout");
#elif defined(NEXT637)
_Static_assert(sizeof(Session20)==11084,"6.39 session layout");
#elif defined(NEXT629)
_Static_assert(sizeof(Session20)==10752,"6.29 session layout");
#elif defined(NEXT628)
_Static_assert(sizeof(Session20)==10752,"6.28 session layout");
#elif defined(NEXT627)
_Static_assert(sizeof(Session20)==10720,"6.27 session layout");
#elif defined(NEXT626)
_Static_assert(sizeof(Session20)==10544,"6.26 session layout");
#elif defined(NEXT625)
_Static_assert(sizeof(Session20)==10252,"6.25 session layout");
#elif defined(NEXT624)
_Static_assert(sizeof(Session20)==10188,"6.24 session layout");
#elif defined(NEXT623)
_Static_assert(sizeof(Session20)==10148,"6.23 session layout");
#elif defined(NEXT621)
_Static_assert(sizeof(Session20)==10116,"6.21 session layout");
#elif defined(NEXT619)
_Static_assert(sizeof(Session20)==10084,"6.19 session layout");
#elif defined(NEXT617)
_Static_assert(sizeof(Session20)==10072,"NCM A/B session layout");
#elif defined(NEXT616)
_Static_assert(sizeof(Session20)==10008,"6.16 session layout");
#elif defined(NEXT615)
_Static_assert(sizeof(Session20)==9996,"6.15 session layout");
#elif defined(NEXT614)
_Static_assert(sizeof(Session20)==9996,"6.14 session layout");
#elif defined(NEXT613)
_Static_assert(sizeof(Session20)==9980,"6.13 session layout");
#elif defined(NEXT612)
_Static_assert(sizeof(Session20)==9980,"6.12 session layout");
#elif defined(NEXT611)
_Static_assert(sizeof(Session20)==9976,"6.11 session layout");
#elif defined(NEXT610)
_Static_assert(sizeof(Session20)==9976,"6.10 session layout");
#elif defined(NEXT69)
_Static_assert(sizeof(Session20)==9960,"6.9 session layout");
#elif defined(NEXT68)
_Static_assert(sizeof(Session20)==9956,"6.8 session layout");
#elif defined(NEXT67)
_Static_assert(sizeof(Session20)==9936,"6.7 session layout");
#elif defined(NEXT66)
_Static_assert(sizeof(Session20)==9904,"6.6 session layout");
#elif defined(NEXT65)
_Static_assert(sizeof(Session20)==9880,"6.5 session layout");
#elif defined(NEXT64)
_Static_assert(sizeof(Session20)==9848,"6.4 session layout");
#elif defined(NEXT63)
_Static_assert(sizeof(Session20)==9796,"6.3 session layout");
#elif defined(NEXT62)
_Static_assert(sizeof(Session20)==9720,"6.2 session layout");
#elif defined(NEXT61)
_Static_assert(sizeof(Session20)==9700,"6.1 session layout");
#elif defined(NEXT60)
_Static_assert(sizeof(Session20)==9692,"6.0 session layout");
#elif defined(V1AUTH59)
_Static_assert(sizeof(Session20)==9648,"5.9 session layout");
#elif defined(V158)
_Static_assert(sizeof(Session20)==5496,"5.8 session layout");
#elif defined(POWER57)
_Static_assert(sizeof(Session20)==5492,"5.7 session layout");
#elif defined(CAPS56)
_Static_assert(sizeof(Session20)==5488,"5.6 session layout");
#elif defined(MFI55)
_Static_assert(sizeof(Session20)==9648,"5.5 session layout");
#elif defined(PUBLIC40)
_Static_assert(sizeof(Session20)==2016,"4.0 session layout");
#elif defined(FLOW44)
_Static_assert(sizeof(Session20)==2024,"4.4 session layout");
#elif defined(IDENT51)
_Static_assert(sizeof(Session20)==5476,"5.1 session layout");
#elif defined(CSM50)
_Static_assert(sizeof(Session20)==5424,"5.0 session layout");
#elif defined(ISYN49)
_Static_assert(sizeof(Session20)==5388,"4.9 session layout");
#elif defined(KTLS48)
_Static_assert(sizeof(Session20)==5340,"4.8 session layout");
#elif defined(KIT47)
_Static_assert(sizeof(Session20)==5296,"4.7 session layout");
#elif defined(PAIR46)
_Static_assert(sizeof(Pair46Stat)==116 && sizeof(Pair46Pre)==3152 &&
               sizeof(Session20)==5276,"4.6 session layout");
#elif defined(CONTROL39)
_Static_assert(sizeof(Session20)==2008,"3.9 session layout");
#elif defined(COEX29)
_Static_assert(sizeof(Session20)==2292,"2.9 session layout");
#elif defined(COMBO28)
_Static_assert(sizeof(Session20)==2276,"2.8 session layout");
#elif defined(RECORD27)
_Static_assert(sizeof(Session20)==2244,"2.7 session layout");
#elif defined(DNS26)
_Static_assert(sizeof(Session20)==2220,"2.6 session layout");
#elif defined(RETRY38)
_Static_assert(sizeof(Session20)==2380,"3.8 session layout");
#elif defined(ORDER34)
_Static_assert(sizeof(Session20)==2372,"3.4 session layout");
#elif defined(SPLIT33)
_Static_assert(sizeof(Session20)==2360,"3.3 session layout");
#elif defined(DETAIL32)
_Static_assert(sizeof(Session20)==2304,"3.2 session layout");
#elif defined(DIRECT31)
_Static_assert(sizeof(Session20)==2272,"3.1 session layout");
#elif defined(ASK30)
_Static_assert(sizeof(Session20)==2260,"3.0 session layout");
#elif defined(ND25)
_Static_assert(sizeof(Session20)==2204,"2.5 session layout");
#elif defined(NET634) && defined(NET636)
_Static_assert(sizeof(Session20)==2372,"6.36 session layout");
#elif defined(NET634) && defined(NET635)
_Static_assert(sizeof(Session20)==2356,"6.35 session layout");
#elif defined(NET634)
_Static_assert(sizeof(Session20)==2340,"6.34 session layout");
#elif defined(PASSIVE630)
_Static_assert(sizeof(Session20)==2252,"6.30 session layout");
#elif defined(TRAFFIC24)
_Static_assert(sizeof(Session20)==2156,"2.4 session layout");
#elif defined(WAIT23)
_Static_assert(sizeof(Session20)==1900,"2.3 session layout");
#elif defined(RX22)
_Static_assert(sizeof(Session20)==1884,"2.2 session layout");
#elif defined(NTB21)
_Static_assert(sizeof(Session20)==1772,"2.1 session layout");
#else
_Static_assert(sizeof(Session20)==1408,"2.0 session layout");
#endif
#define LIVE_BYTES sizeof(Session20)
extern U InterlockedCompareExchange(volatile U*,U,U);
#else
#define LIVE_BYTES sizeof(Snapshot)
#endif
#ifdef MODE19
_Static_assert(sizeof(Snapshot)==564,"1.9 exchange");
#elif defined(TYPE18)
_Static_assert(sizeof(Snapshot)==504,"1.8 exchange");
#elif defined(LINK17)
_Static_assert(sizeof(Snapshot)==472,"1.7 exchange");
#elif defined(HELLO16)
_Static_assert(sizeof(Snapshot)==440,"1.6 exchange");
#elif defined(ROUTE15)
_Static_assert(sizeof(Snapshot)==388,"1.5 exchange");
#elif defined(MATCH14)
_Static_assert(sizeof(Snapshot)==288,"1.4 exchange");
#elif defined(CFG13)
_Static_assert(sizeof(Snapshot)==268,"1.3 exchange");
#else
_Static_assert(sizeof(Snapshot)==48,"live exchange");
#endif
enum { VALID12=1, BAD_TABLE12, BAD_DEVICE12, WRONG12, NO_ACTIVE12, BAD_CONFIG12 };

