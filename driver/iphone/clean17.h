// Only byte-identical legacy helper EXEs. No wildcard or registry cleanup.
#ifdef NEXT693
/* 6.93+ uses self-isolated IPSD693.EXE / IPUSB693.DLL and drops legacy pre-6.92 embedded images
   so IPNCM693.EXE stays compact (~1.1 MB vs 12.3 MB) and boots quickly from SD. */
static void clean_old17(int current) {
    if (current == 2) {
        gate->removed = 0u;
        gate->skipped = 0u;
        return;
    }
    MessageBoxW(0, current ? VERSION_TEXT L" 临时匹配及文件已清理。" : VERSION_TEXT L" 临时文件未完全清理。", CAP, 0x40000);
}
#else
#include "../../.build/temp_image.h"
#undef helper12
#include "../../.build/helper12.h"
#include "../../.build/helper13.h"
#include "../../.build/helper14.h"
#include "../../.build/helper15.h"
#include "../../.build/helper16.h"
#ifdef TYPE18
#include "../../.build/helper17.h"
#endif
#ifdef MODE19
#include "../../.build/helper18.h"
#endif
#ifdef SWITCH20
#include "../../.build/helper19.h"
#endif
#ifdef NTB21
#include "../../.build/helper20.h"
#endif
#ifdef RX22
#include "../../.build/helper21.h"
#endif
#ifdef WAIT23
#include "../../.build/helper22.h"
#endif
#ifdef TRAFFIC24
#include "../../.build/helper23.h"
#endif
#ifdef DNS26
#include "../../.build/helper25.h"
#endif
#if defined(ND25) || defined(DNS26)
#include "../../.build/helper24.h"
#endif
#ifdef RECORD27
#include "../../.build/helper26.h"
#endif
#ifdef COMBO28
#include "../../.build/helper27.h"
#endif
#ifdef COEX29
#include "../../.build/helper28.h"
#endif
#ifdef ASK30
#include "../../.build/helper25.h"
#include "../../.build/helper26.h"
#include "../../.build/helper27.h"
#include "../../.build/helper28.h"
#include "../../.build/helper29.h"
#endif
#ifdef DIRECT31
#include "../../.build/helper30.h"
#endif
#ifdef DETAIL32
#include "../../.build/helper31.h"
#endif
#ifdef SPLIT33
#include "../../.build/helper32.h"
#endif
#ifdef ORDER34
#include "../../.build/helper33.h"
#endif
#ifdef RETRY38
#include "../../.build/helper34.h"
#endif
#ifdef CONTROL39
#include "../../.build/helper23.h"
#include "../../.build/helper24.h"
#include "../../.build/helper25.h"
#include "../../.build/helper26.h"
#include "../../.build/helper28.h"
#include "../../.build/helper29.h"
#include "../../.build/helper30.h"
#include "../../.build/helper31.h"
#include "../../.build/helper32.h"
#include "../../.build/helper33.h"
#include "../../.build/helper34.h"
#include "../../.build/helper38.h"
#endif
#if defined(FLOW44) || defined(PAIR46)
#include "../../.build/helper40.h"
#endif
#ifdef PAIR46
#include "../../.build/helper44.h"
#ifdef NEXT637
#include "../../.build/helper636.h"
#endif
#ifdef NEXT629
#include "../../.build/helper628.h"
#endif
#ifdef NEXT628
#include "../../.build/helper627.h"
#endif
#ifdef NEXT627
#include "../../.build/helper626.h"
#endif
#ifdef NEXT626
#include "../../.build/helper625.h"
#endif
#if defined(NEXT625) || defined(NEXT626)
#include "../../.build/helper624.h"
#endif
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
#include "../../.build/helper623.h"
#endif
#ifdef NEXT623
#include "../../.build/helper622.h"
#endif
#ifdef NEXT622
#include "../../.build/helper621.h"
#endif
#ifdef NEXT621
#include "../../.build/helper620.h"
#endif
#ifdef NEXT620
#include "../../.build/helper619.h"
#endif
#ifdef NEXT619
#include "../../.build/helper618.h"
#endif
#ifdef NEXT618
#include "../../.build/helper617.h"
#endif
#ifdef NEXT617
#include "../../.build/helper616.h"
#endif
#ifdef NEXT616
#include "../../.build/helper615.h"
#endif
#ifdef NEXT615
#include "../../.build/helper614.h"
#endif
#ifdef NEXT614
#include "../../.build/helper613.h"
#endif
#ifdef NEXT613
#include "../../.build/helper612.h"
#endif
#ifdef NEXT612
#include "../../.build/helper611.h"
#endif
#ifdef NEXT611
#include "../../.build/helper610.h"
#endif
#ifdef NEXT610
#include "../../.build/helper69.h"
#endif
#ifdef NEXT69
#include "../../.build/helper68.h"
#endif
#ifdef NEXT68
#include "../../.build/helper67.h"
#endif
#ifdef NEXT67
#include "../../.build/helper66.h"
#endif
#ifdef NEXT66
#include "../../.build/helper65.h"
#endif
#ifdef NEXT65
#include "../../.build/helper64.h"
#endif
#ifdef NEXT64
#include "../../.build/helper63.h"
#endif
#ifdef NEXT63
#include "../../.build/helper62.h"
#endif
#ifdef NEXT62
#include "../../.build/helper61.h"
#endif
#ifdef NEXT61
#include "../../.build/helper60.h"
#endif
#ifdef NEXT60
#include "../../.build/helper59.h"
#endif
#ifdef V1AUTH59
#include "../../.build/helper58.h"
#include "../../.build/helper57.h"
#include "../../.build/helper56.h"
#include "../../.build/helper55.h"
#endif
#ifdef V158
#include "../../.build/helper57.h"
#endif
#ifdef POWER57
#include "../../.build/helper56.h"
#endif
#if defined(MFI55) || defined(CAPS56)
#include "../../.build/helper54.h"
#endif
#ifdef POST54
#include "../../.build/helper53.h"
#endif
#ifdef INIT53
#include "../../.build/helper52.h"
#endif
#ifdef DESC52
#include "../../.build/helper51.h"
#endif
#ifdef IDENT51
#include "../../.build/helper50.h"
#endif
#ifdef CSM50
#include "../../.build/helper49.h"
#endif
#ifdef ISYN49
#include "../../.build/helper48.h"
#endif
#ifdef KTLS48
#include "../../.build/helper47.h"
#endif
#ifdef KIT47
#include "../../.build/helper46.h"
#endif
#endif
#if defined(PUBLIC40) || defined(FLOW44) || defined(PAIR46)
#include "../../.build/helper39.h"
#endif
#define OLD17(file,data) { L"\\Temp\\" file, data, sizeof(data) }
static const struct { const C *path; const unsigned char *bytes; U size; } old17[]={
    OLD17(L"CPUSB10.EXE",temp_image), OLD17(L"IPRUN12.EXE",helper12),
    OLD17(L"IPRUN13.EXE",helper13), OLD17(L"IPRUN14.EXE",helper14),
    OLD17(L"IPRUN15.EXE",helper15), OLD17(L"IPRUN16.EXE",helper16),
#ifdef TYPE18
    OLD17(L"IPRUN17.EXE",helper17),
#ifdef MODE19
    OLD17(L"IPRUN18.EXE",helper18),
#ifdef SWITCH20
    OLD17(L"IPRUN19.EXE",helper19),
#ifdef NTB21
    OLD17(L"IPRUN20.EXE",helper20)
#ifdef RX22
    ,OLD17(L"IPRUN21.EXE",helper21)
#ifdef WAIT23
    ,OLD17(L"IPRUN22.EXE",helper22)
#ifdef CONTROL39
    ,OLD17(L"IPRUN23.EXE",helper23)
    ,OLD17(L"IPRUN24.EXE",helper24)
    ,OLD17(L"IPRUN25.EXE",helper25)
    ,OLD17(L"IPRUN26.EXE",helper26)
    ,OLD17(L"IPRUN27.EXE",helper27)
    ,OLD17(L"IPRUN28.EXE",helper28)
    ,OLD17(L"IPRUN29.EXE",helper29)
    ,OLD17(L"IPRUN30.EXE",helper30)
    ,OLD17(L"IPRUN31.EXE",helper31)
    ,OLD17(L"IPRUN32.EXE",helper32)
    ,OLD17(L"IPRUN33.EXE",helper33)
    ,OLD17(L"IPRUN34.EXE",helper34)
    ,OLD17(L"IPRUN38.EXE",helper38)
#if defined(PUBLIC40) || defined(FLOW44) || defined(PAIR46)
    ,OLD17(L"IPRUN39.EXE",helper39)
#endif
#if defined(FLOW44) || defined(PAIR46)
    ,OLD17(L"IPRUN40.EXE",helper40)
#endif
#ifdef PAIR46
    ,OLD17(L"IPRUN44.EXE",helper44)
#ifdef NEXT637
    ,OLD17(L"IPRUN636.EXE",helper636)
#endif
#ifdef NEXT629
    ,OLD17(L"IPRUN628.EXE",helper628)
#endif
#ifdef NEXT628
    ,OLD17(L"IPRUN627.EXE",helper627)
#endif
#ifdef NEXT627
    ,OLD17(L"IPRUN626.EXE",helper626)
#endif
#ifdef NEXT626
    ,OLD17(L"IPRUN625.EXE",helper625)
#endif
#if defined(NEXT625) || defined(NEXT626)
    ,OLD17(L"IPRUN624.EXE",helper624)
#endif
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
    ,OLD17(L"IPRUN623.EXE",helper623)
#endif
#ifdef NEXT623
    ,OLD17(L"IPRUN622.EXE",helper622)
#endif
#ifdef NEXT622
    ,OLD17(L"IPRUN621.EXE",helper621)
#endif
#ifdef NEXT621
    ,OLD17(L"IPRUN620.EXE",helper620)
#endif
#ifdef NEXT620
    ,OLD17(L"IPRUN619.EXE",helper619)
#endif
#ifdef NEXT619
    ,OLD17(L"IPRUN618.EXE",helper618)
#endif
#ifdef NEXT618
    ,OLD17(L"IPRUN617.EXE",helper617)
#endif
#ifdef NEXT617
    ,OLD17(L"IPRUN616.EXE",helper616)
#endif
#ifdef NEXT616
    ,OLD17(L"IPRUN615.EXE",helper615)
#endif
#ifdef NEXT615
    ,OLD17(L"IPRUN614.EXE",helper614)
#endif
#ifdef NEXT614
    ,OLD17(L"IPRUN613.EXE",helper613)
#endif
#ifdef NEXT613
    ,OLD17(L"IPRUN612.EXE",helper612)
#endif
#ifdef NEXT612
    ,OLD17(L"IPRUN611.EXE",helper611)
#endif
#ifdef NEXT611
    ,OLD17(L"IPRUN610.EXE",helper610)
#endif
#ifdef NEXT610
    ,OLD17(L"IPRUN69.EXE",helper69)
#endif
#ifdef NEXT69
    ,OLD17(L"IPRUN68.EXE",helper68)
#endif
#ifdef NEXT68
    ,OLD17(L"IPRUN67.EXE",helper67)
#endif
#ifdef NEXT67
    ,OLD17(L"IPRUN66.EXE",helper66)
#endif
#ifdef NEXT66
    ,OLD17(L"IPRUN65.EXE",helper65)
#endif
#ifdef NEXT65
    ,OLD17(L"IPRUN64.EXE",helper64)
#endif
#ifdef NEXT64
    ,OLD17(L"IPRUN63.EXE",helper63)
#endif
#ifdef NEXT63
    ,OLD17(L"IPRUN62.EXE",helper62)
#endif
#ifdef NEXT62
    ,OLD17(L"IPRUN61.EXE",helper61)
#endif
#ifdef NEXT61
    ,OLD17(L"IPRUN60.EXE",helper60)
#endif
#ifdef NEXT60
    ,OLD17(L"IPRUN59.EXE",helper59)
#endif
#ifdef V1AUTH59
    ,OLD17(L"IPRUN58.EXE",helper58)
    ,OLD17(L"IPRUN57.EXE",helper57)
    ,OLD17(L"IPRUN56.EXE",helper56)
    ,OLD17(L"IPRUN55.EXE",helper55)
#endif
#ifdef V158
    ,OLD17(L"IPRUN57.EXE",helper57)
#endif
#ifdef POWER57
    ,OLD17(L"IPRUN56.EXE",helper56)
#endif
#if defined(MFI55) || defined(CAPS56)
    ,OLD17(L"IPRUN54.EXE",helper54)
#endif
#ifdef POST54
    ,OLD17(L"IPRUN53.EXE",helper53)
#endif
#ifdef INIT53
    ,OLD17(L"IPRUN52.EXE",helper52)
#endif
#ifdef DESC52
    ,OLD17(L"IPRUN51.EXE",helper51)
#endif
#ifdef IDENT51
    ,OLD17(L"IPRUN50.EXE",helper50)
#endif
#ifdef CSM50
    ,OLD17(L"IPRUN49.EXE",helper49)
#endif
#ifdef ISYN49
    ,OLD17(L"IPRUN48.EXE",helper48)
#endif
#ifdef KTLS48
    ,OLD17(L"IPRUN47.EXE",helper47)
#endif
#ifdef KIT47
    ,OLD17(L"IPRUN46.EXE",helper46)
#endif
#endif
#endif
#ifdef TRAFFIC24
    ,OLD17(L"IPRUN23.EXE",helper23)
#if defined(ND25) || defined(DNS26)
    ,OLD17(L"IPRUN24.EXE",helper24)
#ifdef ASK30
    ,OLD17(L"IPRUN25.EXE",helper25)
    ,OLD17(L"IPRUN26.EXE",helper26)
    ,OLD17(L"IPRUN27.EXE",helper27)
    ,OLD17(L"IPRUN28.EXE",helper28)
    ,OLD17(L"IPRUN29.EXE",helper29)
#ifdef DIRECT31
    ,OLD17(L"IPRUN30.EXE",helper30)
#ifdef DETAIL32
    ,OLD17(L"IPRUN31.EXE",helper31)
#ifdef SPLIT33
    ,OLD17(L"IPRUN32.EXE",helper32)
#ifdef ORDER34
    ,OLD17(L"IPRUN33.EXE",helper33)
#ifdef RETRY38
    ,OLD17(L"IPRUN34.EXE",helper34)
#endif
#endif
#endif
#endif
#endif
#endif
#ifdef DNS26
    ,OLD17(L"IPRUN25.EXE",helper25)
#ifdef RECORD27
    ,OLD17(L"IPRUN26.EXE",helper26)
#ifdef COMBO28
    ,OLD17(L"IPRUN27.EXE",helper27)
#ifdef COEX29
    ,OLD17(L"IPRUN28.EXE",helper28)
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
};
#ifdef NEXT693
#define helper12 helper693
#elif defined(NEXT692)
#define helper12 helper692
#elif defined(NEXT691)
#define helper12 helper691
#elif defined(NEXT690)
#define helper12 helper690
#elif defined(NEXT689)
#define helper12 helper689
#elif defined(NEXT688)
#define helper12 helper688
#elif defined(NEXT687)
#define helper12 helper687
#elif defined(NEXT686)
#define helper12 helper686
#elif defined(NEXT685)
#define helper12 helper685
#elif defined(NEXT684)
#define helper12 helper684
#elif defined(NEXT683)
#define helper12 helper683
#elif defined(NEXT682)
#define helper12 helper682
#elif defined(NEXT681)
#define helper12 helper681
#elif defined(NEXT680)
#define helper12 helper680
#elif defined(NEXT679)
#define helper12 helper679
#elif defined(NEXT678)
#define helper12 helper678
#elif defined(NEXT677)
#define helper12 helper677
#elif defined(NEXT676)
#define helper12 helper676
#elif defined(NEXT675)
#define helper12 helper675
#elif defined(NEXT674)
#define helper12 helper674
#elif defined(NEXT673)
#define helper12 helper673
#elif defined(NEXT672)
#define helper12 helper672
#elif defined(NEXT671)
#define helper12 helper671
#elif defined(NEXT670)
#define helper12 helper670
#elif defined(NEXT669)
#define helper12 helper669
#elif defined(NEXT668)
#define helper12 helper668
#elif defined(NEXT667)
#define helper12 helper667
#elif defined(NEXT666)
#define helper12 helper666
#elif defined(NEXT665)
#define helper12 helper665
#elif defined(NEXT664)
#define helper12 helper664
#elif defined(NEXT663)
#define helper12 helper663
#elif defined(NEXT662)
#define helper12 helper662
#elif defined(NEXT661)
#define helper12 helper661
#elif defined(NEXT660)
#define helper12 helper660
#elif defined(NEXT659)
#define helper12 helper659
#elif defined(NEXT658)
#define helper12 helper658
#elif defined(NEXT657)
#define helper12 helper657
#elif defined(NEXT656)
#define helper12 helper656
#elif defined(NEXT655)
#define helper12 helper655
#elif defined(NEXT654)
#define helper12 helper654
#elif defined(NEXT653)
#define helper12 helper653
#elif defined(NEXT652)
#define helper12 helper652
#elif defined(NEXT651)
#define helper12 helper651
#elif defined(NEXT650)
#define helper12 helper650
#elif defined(NEXT649)
#define helper12 helper649
#elif defined(NEXT648)
#define helper12 helper648
#elif defined(NEXT647)
#define helper12 helper647
#elif defined(NEXT646)
#define helper12 helper646
#elif defined(NEXT645)
#define helper12 helper645
#elif defined(NEXT644)
#define helper12 helper644
#elif defined(NEXT643)
#define helper12 helper643
#elif defined(NEXT642)
#define helper12 helper642
#elif defined(NEXT641)
#define helper12 helper641
#elif defined(NEXT640)
#define helper12 helper640
#elif defined(NEXT637)
#define helper12 helper637
#elif defined(NEXT629)
#define helper12 helper629
#elif defined(NEXT628)
#define helper12 helper628
#elif defined(NEXT627)
#define helper12 helper627
#elif defined(NEXT626)
#define helper12 helper626
#elif defined(NEXT625)
#define helper12 helper625
#elif defined(NEXT624)
#define helper12 helper624
#elif defined(NEXT623)
#define helper12 helper623
#elif defined(NEXT622)
#define helper12 helper622
#elif defined(NEXT621)
#define helper12 helper621
#elif defined(NEXT620)
#define helper12 helper620
#elif defined(NEXT619)
#define helper12 helper619
#elif defined(NEXT618)
#define helper12 helper618
#elif defined(NEXT617)
#define helper12 helper617
#elif defined(NEXT616)
#define helper12 helper616
#elif defined(NEXT615)
#define helper12 helper615
#elif defined(NEXT614)
#define helper12 helper614
#elif defined(NEXT613)
#define helper12 helper613
#elif defined(NEXT612)
#define helper12 helper612
#elif defined(NEXT611)
#define helper12 helper611
#elif defined(NEXT610)
#define helper12 helper610
#elif defined(NEXT69)
#define helper12 helper69
#elif defined(NEXT68)
#define helper12 helper68
#elif defined(NEXT67)
#define helper12 helper67
#elif defined(NEXT66)
#define helper12 helper66
#elif defined(NEXT65)
#define helper12 helper65
#elif defined(NEXT64)
#define helper12 helper64
#elif defined(NEXT63)
#define helper12 helper63
#elif defined(NEXT62)
#define helper12 helper62
#elif defined(NEXT61)
#define helper12 helper61
#elif defined(NEXT60)
#define helper12 helper60
#elif defined(V1AUTH59)
#define helper12 helper59
#elif defined(V158)
#define helper12 helper58
#elif defined(POWER57)
#define helper12 helper57
#elif defined(CAPS56)
#define helper12 helper56
#elif defined(MFI55)
#define helper12 helper55
#elif defined(POST54)
#define helper12 helper54
#elif defined(INIT53)
#define helper12 helper53
#elif defined(DESC52)
#define helper12 helper52
#elif defined(IDENT51)
#define helper12 helper51
#elif defined(CSM50)
#define helper12 helper50
#elif defined(ISYN49)
#define helper12 helper49
#elif defined(KTLS48)
#define helper12 helper48
#elif defined(KIT47)
#define helper12 helper47
#elif defined(PAIR46)
#define helper12 helper46
#elif defined(PUBLIC40)
#define helper12 helper40
#elif defined(FLOW44)
#define helper12 helper44
#elif defined(CONTROL39)
#define helper12 helper39
#elif defined(RETRY38)
#define helper12 helper38
#elif defined(ORDER34)
#define helper12 helper34
#elif defined(SPLIT33)
#define helper12 helper33
#elif defined(DETAIL32)
#define helper12 helper32
#elif defined(DIRECT31)
#define helper12 helper31
#elif defined(ASK30)
#define helper12 helper30
#elif defined(COEX29)
#define helper12 helper29
#elif defined(COMBO28)
#define helper12 helper28
#elif defined(RECORD27)
#define helper12 helper27
#elif defined(DNS26)
#define helper12 helper26
#elif defined(ND25)
#define helper12 helper25
#elif defined(NET634)
#if defined(NET636)
#define helper12 helper636
#elif defined(NET635)
#define helper12 helper635
#else
#define helper12 helper634
#endif
#elif defined(PASSIVE630)
#define helper12 helper630
#elif defined(TRAFFIC24)
#define helper12 helper24
#elif defined(WAIT23)
#define helper12 helper23
#elif defined(RX22)
#define helper12 helper22
#elif defined(NTB21)
#define helper12 helper21
#elif defined(SWITCH20)
#define helper12 helper20
#elif defined(MODE19)
#define helper12 helper19
#elif defined(TYPE18)
#define helper12 helper18
#else
#define helper12 helper17
#endif
static void clean_old17(int current) {
    U removed=0,skipped=0;
    for(U i=0;i<sizeof(old17)/sizeof(old17[0]);i++) {
        const C *p=old17[i].path;
        if(!matches(p,old17[i].bytes,old17[i].size)) {
            U h=CreateFileW(p,0x80000000,1,0,3,0x80,0);
            if(h==BAD && GetLastError()==2) continue;
            if(h!=BAD) CloseHandle(h);
            skipped++; continue;
        }
        if(!remove12(p)) { skipped++; continue; }
        U h=CreateFileW(p,0x80000000,1,0,3,0x80,0);
        if(h==BAD && GetLastError()==2) removed++;
        else { if(h!=BAD) CloseHandle(h); skipped++; }
    }
#ifdef TYPE18
    if(current==2) {
        gate->removed=removed;
        gate->skipped=skipped;
        return;
    }
#endif
    C summary[]=L"旧版助手已删除 0 个，未确认 0 个。\r\n";
    U k=0;
#ifndef NTB21
    for(U j=0;summary[j];j++) if(summary[j]=='0') summary[j]+=(k++?skipped:removed);
#endif
    C msg[128]; U at=0;
    const C *status=current?VERSION_TEXT L" 临时匹配及文件已清理。":VERSION_TEXT L" 临时文件未完全清理。";
#ifdef NTB21
    for(U j=0;summary[j];j++) {
        if(summary[j]!='0') msg[at++]=summary[j];
        else {
            U count=k++?skipped:removed;
#ifdef V1AUTH59
            // The 5.9 cleanup list has more than 39 verified helpers.
            if(count>99) count=99;
            if(count>=10) { msg[at++]='0'+count/10; count%=10; }
#else
#ifdef RX22
#if defined(DIRECT31) || defined(CONTROL39)
#ifdef KTLS48
            if(count>=30) { msg[at++]='3'; count-=30; }
            else
#endif
            if(count>=20) { msg[at++]='2'; count-=20; }
            else
#endif
            if(count>=10) { msg[at++]='1'; count-=10; }
#else
            if(count==10) { msg[at++]='1'; count=0; }
#endif
#endif
            msg[at++]='0'+count;
        }
    }
#else
    for(U j=0;summary[j];j++) msg[at++]=summary[j];
#endif
    while(*status) msg[at++]=*status++;
    msg[at]=0;
    MessageBoxW(0,msg,CAP,0x40000);
}
#endif
