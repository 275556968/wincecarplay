#include "live.h"
#ifdef NEXT680
#include "vid680.h"
#ifdef NEXT683
#include "vid683_async.h"
#include "aud683_wave.h"
#endif
#elif defined(NEXT679)
#include "vid679.h"
#endif
static U playing,phase,started,remaining,attempted,armed,clean,pinned,liveMap,dllGone;
#ifdef NEXT685
static U deferredCleanup685;
#endif
static Snapshot *snap;
#ifdef NEXT617
static U selectedMode617;
#ifdef NEXT637
static const C pattern[]=USB L"QH00.TXT";
#elif defined(NEXT629)
static const C pattern[]=USB L"QG00.TXT";
#elif defined(NEXT628)
static const C pattern[]=USB L"QF00.TXT";
#elif defined(NEXT627)
static const C pattern[]=USB L"QE00.TXT";
#elif defined(NEXT626)
static const C pattern[]=USB L"QD00.TXT";
#elif defined(NEXT625)
static const C pattern[]=USB L"QC00.TXT";
#elif defined(NEXT624)
static const C pattern[]=USB L"QB00.TXT";
#elif defined(NEXT623)
static const C pattern[]=USB L"QA00.TXT";
#elif defined(NEXT622)
static const C pattern[]=USB L"PZ00.TXT";
#elif defined(NEXT621)
static const C pattern[]=USB L"PY00.TXT";
#elif defined(NEXT620)
static const C pattern[]=USB L"PX00.TXT";
#elif defined(NEXT619)
static const C pattern[]=USB L"PV00.TXT";
#elif defined(NEXT618)
static const C pattern[]=USB L"PU00.TXT";
#else
static const C pattern[]=USB L"PT00.TXT";
#endif
#elif defined(NEXT616)
static const C pattern[]=USB L"PS00.TXT";
#elif defined(NEXT615)
static const C pattern[]=USB L"PQ00.TXT";
#elif defined(NEXT614)
static const C pattern[]=USB L"PP00.TXT";
#elif defined(NEXT613)
static const C pattern[]=USB L"PN00.TXT";
#elif defined(NEXT612)
static const C pattern[]=USB L"PM00.TXT";
#elif defined(NEXT611)
static const C pattern[]=USB L"PL00.TXT";
#elif defined(NEXT610)
static const C pattern[]=USB L"PK00.TXT";
#elif defined(NEXT69)
static const C pattern[]=USB L"PJ00.TXT";
#elif defined(NEXT68)
static const C pattern[]=USB L"PI00.TXT";
#elif defined(NEXT67)
static const C pattern[]=USB L"PH00.TXT";
#elif defined(NEXT66)
static const C pattern[]=USB L"PG00.TXT";
#elif defined(NEXT65)
static const C pattern[]=USB L"PF00.TXT";
#elif defined(NEXT64)
static const C pattern[]=USB L"PE00.TXT";
#elif defined(NEXT63)
static const C pattern[]=USB L"PD00.TXT";
#elif defined(NEXT62)
static const C pattern[]=USB L"PC00.TXT";
#elif defined(NEXT61)
static const C pattern[]=USB L"PB00.TXT";
#elif defined(NEXT60)
static const C pattern[]=USB L"PA00.TXT";
#elif defined(V1AUTH59)
static const C pattern[]=USB L"DA00.TXT";
#elif defined(V158)
static const C pattern[]=USB L"V100.TXT";
#elif defined(POWER57)
static const C pattern[]=USB L"PW00.TXT";
#elif defined(CAPS56)
static const C pattern[]=USB L"LC00.TXT";
#elif defined(MFI55)
static const C pattern[]=USB L"MF00.TXT";
#elif defined(POST54)
static const C pattern[]=USB L"PO00.TXT";
#elif defined(INIT53)
static const C pattern[]=USB L"IU00.TXT";
#elif defined(DESC52)
static const C pattern[]=USB L"DP00.TXT";
#elif defined(IDENT51)
static const C pattern[]=USB L"DI00.TXT";
#elif defined(CSM50)
static const C pattern[]=USB L"CM00.TXT";
#elif defined(ISYN49)
static const C pattern[]=USB L"IS00.TXT";
#elif defined(KTLS48)
static const C pattern[]=USB L"KS00.TXT";
#elif defined(KIT47)
static const C pattern[]=USB L"CK00.TXT";
#elif defined(PAIR46)
static const C pattern[]=USB L"PR00.TXT";
#elif defined(PUBLIC40)
static const C pattern[]=USB L"PK00.TXT";
#elif defined(FLOW44)
static const C pattern[]=USB L"FL00.TXT";
#elif defined(CONTROL39)
static const C pattern[]=USB L"WC00.TXT";
#elif defined(COEX29)
static const C pattern[]=USB L"CX00.TXT";
#elif defined(COMBO28)
static const C pattern[]=USB L"CB00.TXT";
#elif defined(RECORD27)
static const C pattern[]=USB L"DR00.TXT";
#elif defined(DNS26)
static const C pattern[]=USB L"DN00.TXT";
#elif defined(RETRY38)
static const C pattern[]=USB L"RT00.TXT";
#elif defined(ORDER34)
static const C pattern[]=USB L"OR00.TXT";
#elif defined(SPLIT33)
static const C pattern[]=USB L"SP00.TXT";
#elif defined(DETAIL32)
static const C pattern[]=USB L"DT00.TXT";
#elif defined(DIRECT31)
static const C pattern[]=USB L"DQ00.TXT";
#elif defined(ASK30)
static const C pattern[]=USB L"AQ00.TXT";
#elif defined(ND25)
static const C pattern[]=USB L"NN00.TXT";
#elif defined(NET634)
#if defined(NET636)
static const C pattern[]=USB L"QL00.TXT";
#elif defined(NET635)
static const C pattern[]=USB L"QK00.TXT";
#else
static const C pattern[]=USB L"QJ00.TXT";
#endif
#elif defined(PASSIVE630)
static const C pattern[]=USB L"QH00.TXT";
#elif defined(TRAFFIC24)
static const C pattern[]=USB L"NV00.TXT";
#elif defined(WAIT23)
static const C pattern[]=USB L"NS00.TXT";
#elif defined(RX22)
static const C pattern[]=USB L"NR00.TXT";
#elif defined(NTB21)
static const C pattern[]=USB L"NB00.TXT";
#elif defined(SWITCH20)
static const C pattern[]=USB L"NC00.TXT";
#elif defined(MODE19)
static const C pattern[]=USB L"MD00.TXT";
#elif defined(TYPE18)
static const C pattern[]=USB L"QT00.TXT";
#elif defined(LINK17)
static const C pattern[]=USB L"LK00.TXT";
#elif defined(HELLO16)
static const C pattern[]=USB L"HV00.TXT";
#elif defined(ROUTE15)
static const C pattern[]=USB L"MX00.TXT";
#elif defined(MATCH14)
static const C pattern[]=USB L"IM00.TXT";
static U offer14,waitStart14,bound14;
#define WAIT_SECONDS 25
#elif defined(CFG13)
static const C pattern[]=USB L"IC00.TXT";
#else
static const C pattern[]=USB L"IL00.TXT";
#endif
#ifndef WAIT_SECONDS
#define WAIT_SECONDS 45
#endif
static C dest[sizeof(pattern)/sizeof(C)];
static const C *note;
enum { REMOVE, WAIT_PHONE, RETURN_DISK, SAVED, BETWEEN14, PREPARE46 };
#include "../../probe/phone.h"
#ifdef PAIR46
#include "../../probe/prep46.h"
#ifdef NEXT684
#include "pair684_store.h"
#endif
#endif
#ifdef SWITCH20
#ifdef NEXT684
#include "ui684.h"
#elif defined(NEXT683)
#include "ui683.h"
#elif defined(NEXT681)
#include "touch681_ui.h"
#endif
#include "watch20.h"
#endif
#ifdef ROUTE15
#include "route15.h"
#endif

static int initial_scan(void) {
    open_key=find(L"RegOpenKeyExW"); enum_key=find(L"RegEnumKeyExW");
    read_value=find(L"RegQueryValueExW"); close_key=find(L"RegCloseKey");
    if(!open_key || !enum_key || !read_value || !close_key || !reg12()) return 0;
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    // The SD slot is not a USB mass-storage device. Refuse a second USB disk.
#ifdef NEXT685
    /* A deferred 6.85 cleanup leaves an owned temporary rule until the next
       launch after the phone is removed; let prepare() remove it silently. */
    if(inventory(&initial) || initial.mass ||
       (state12()!=ABSENT12 && state12()!=OWN12)) return 0;
#else
    if(inventory(&initial) || initial.mass || state12()!=ABSENT12) return 0;
#endif
#else
    if(inventory(&initial) || !initial.mass || state12()!=ABSENT12) return 0;
#endif
#ifdef V1AUTH59
    prep59_auth_early();
#endif
#ifdef NEXT684
    (void)pair684_exists();
#endif
    put(0xfeff);
#ifdef TYPE18
#ifdef NEXT697
    add(L"CEProbe 6.97 / 05AC:12A8 / boot-diag + short-drag + cvr-cost / SD\r\n");
#elif defined(NEXT696)
    add(L"CEProbe 6.96 / 05AC:12A8 / armv6-simd + boot-autostart + bt-default + pad-touch + cvr-2buf / SD\r\n");
#elif defined(NEXT695)
    add(L"CEProbe 6.95 / 05AC:12A8 / standby-autostart + usb-bt-wake + zcopy-prewait + sync-lock / SD\r\n");
#elif defined(NEXT694)
    add(L"CEProbe 6.94 / 05AC:12A8 / touch-unstarve + res400-sync + timer5ms + aud-pool / SD\r\n");
#elif defined(NEXT693)
    add(L"CEProbe 6.93 / 05AC:12A8 / cvrwait-fix + periodic-idr + aud-pool + 400x240 + autostart0 / SD\r\n");
#elif defined(NEXT692)
    add(L"CEProbe 6.92 / 05AC:12A8 / multi-phone + caps-fix + 16k-fast-sync + swar2 / SD\r\n");
#elif defined(NEXT691)
    add(L"CEProbe 6.91 / 05AC:12A8 / usb-replug-fix + sync-32k-default + swar-v5 / SD\r\n");
#elif defined(NEXT690)
    add(L"CEProbe 6.90 / 05AC:12A8 / swar-v5-dec + smooth-bp + fast-blit / SD\r\n");
#elif defined(NEXT689)
    add(L"CEProbe 6.89 / 05AC:12A8 / zero-drop-ring + smooth-audio + bt-mode / SD\r\n");
#elif defined(NEXT688)
    add(L"CEProbe 6.88 / 05AC:12A8 / scalar-v5 + audio-fix + usb-replug + cfg-store / SD\r\n");
#elif defined(NEXT687)
    add(L"CEProbe 6.87 / 05AC:12A8 / res-select + tcp-bp + audio-diag + usb-accept / SD\r\n");
#elif defined(NEXT686)
    add(L"CEProbe 6.86 / 05AC:12A8 / low-res 480x288 + audio-take + usb-prompt / SD\r\n");
#elif defined(NEXT685)
    add(L"CEProbe 6.85 / 05AC:12A8 / cfg6 NCM 3/4 carplay + fast-dec + gop-guard + audio-fix + usb-install / SD\r\n");
#elif defined(NEXT684)
    add(L"CEProbe 6.84 / 05AC:12A8 / cfg6 NCM 3/4 carplay + fast-dec + gop-guard + audio-mode + pair-cache / SD\r\n");
#elif defined(NEXT683)
    add(L"CEProbe 6.83 / 05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD\r\n");
#elif defined(NEXT682)
    add(L"CEProbe 6.82 / 05AC:12A8 / cfg6 NCM 3/4 stall-diag + single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
#elif defined(NEXT681)
    add(L"CEProbe 6.81 / 05AC:12A8 / cfg6 NCM 3/4 single-touch + visible-exit + hwvid-recover + 120s / SD\r\n");
#elif defined(NEXT680)
    add(L"CEProbe 6.80 / 05AC:12A8 / cfg6 NCM 3/4 hwvid-recover + ncm-reasm + ntp + cmd-viewarea + screen-decrypt + 120s / SD\r\n");
#elif defined(NEXT679)
    add(L"CEProbe 6.79 / 05AC:12A8 / cfg6 NCM 3/4 h264-overlay + cmd-viewarea + screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD\r\n");
#elif defined(NEXT678)
    add(L"CEProbe 6.78 / 05AC:12A8 / cfg6 NCM 3/4 cmd-viewarea + screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD\r\n");
#elif defined(NEXT677)
    add(L"CEProbe 6.77 / 05AC:12A8 / cfg6 NCM 3/4 screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD\r\n");
#elif defined(NEXT676)
    add(L"CEProbe 6.76 / 05AC:12A8 / cfg6 NCM 3/4 screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 60s / SD\r\n");
#elif defined(NEXT675)
    add(L"CEProbe 6.75 / 05AC:12A8 / cfg6 NCM 3/4 timeline + screen-meta + full-duplex + p7b-keep + 60s / SD\r\n");
#elif defined(NEXT674)
    add(L"CEProbe 6.74 / 05AC:12A8 / cfg6 NCM 3/4 screen-meta + full-duplex + p7b-keep + 60s / SD\r\n");
#elif defined(NEXT673)
    add(L"CEProbe 6.73 / 05AC:12A8 / cfg6 NCM 3/4 full-duplex + no-abort + p7b-keep + 60s / SD\r\n");
#elif defined(NEXT672)
    add(L"CEProbe 6.72 / 05AC:12A8 / cfg6 NCM 3/4 p7b-keep + setup-record + ev-ntp-scr + 60s / SD\r\n");
#elif defined(NEXT671)
    add(L"CEProbe 6.71 / 05AC:12A8 / cfg6 NCM 3/4 p7b-wrap + setup-record + ev-ntp-scr + 60s / SD\r\n");
#elif defined(NEXT670)
    add(L"CEProbe 6.70 / 05AC:12A8 / cfg6 NCM 3/4 p7b-sap + setup-record + ev-ntp-scr + 60s / SD\r\n");
#elif defined(NEXT669)
    add(L"CEProbe 6.69 / 05AC:12A8 / cfg6 NCM 3/4 proto-align + auth-sap + info + 60s / SD\r\n");
#elif defined(NEXT668)
    add(L"CEProbe 6.68 / 05AC:12A8 / cfg6 NCM 3/4 startup state + 60s / SD\r\n");
#elif defined(NEXT667)
    add(L"CEProbe 6.67 / 05AC:12A8 / cfg6 NCM 3/4 M4 trace + 60s / SD\r\n");
#elif defined(NEXT666)
    add(L"CEProbe 6.66 / 05AC:12A8 / cfg6 NCM 3/4 startup trace + 60s / SD\r\n");
#elif defined(NEXT665)
    add(L"CEProbe 6.65 / 05AC:12A8 / cfg6 NCM 3/4 async-m3 + pre-srp + 60s / SD\r\n");
#elif defined(NEXT664)
    add(L"CEProbe 6.64 / 05AC:12A8 / cfg6 NCM 3/4 pre-srp + post-v6 + 60s / SD\r\n");
#elif defined(NEXT663)
    add(L"CEProbe 6.63 / 05AC:12A8 / cfg6 NCM 3/4 post-accept-v6 class + 60s / SD\r\n");
#elif defined(NEXT662)
    add(L"CEProbe 6.62 / 05AC:12A8 / cfg6 NCM 3/4 synack-check + ack-win + 60s / SD\r\n");
#elif defined(NEXT661)
    add(L"CEProbe 6.61 / 05AC:12A8 / cfg6 NCM 3/4 ns-attr + post-accept + 60s / SD\r\n");
#elif defined(NEXT660)
    add(L"CEProbe 6.60 / 05AC:12A8 / cfg6 NCM 3/4 peer-first ND + TCP timeline + 60s / SD\r\n");
#elif defined(NEXT659)
    add(L"CEProbe 6.59 / 05AC:12A8 / cfg6 NCM 3/4 single-start + 60s + auth-setup / SD\r\n");
#elif defined(NEXT658)
    add(L"CEProbe 6.58 / 05AC:12A8 / cfg6 NCM 3/4 auth-setup + 60s + hdr2 / SD\r\n");
#elif defined(NEXT657)
    add(L"CEProbe 6.57 / 05AC:12A8 / cfg6 NCM 3/4 live-wnd + rtsp-hdr / SD\r\n");
#elif defined(NEXT656)
    add(L"CEProbe 6.56 / 05AC:12A8 / cfg6 NCM 3/4 post-M4 + auth-setup / SD\r\n");
#elif defined(NEXT655)
    add(L"CEProbe 6.55 / 05AC:12A8 / cfg6 NCM 3/4 pair-verify + HAP / SD\r\n");
#elif defined(NEXT654)
    add(L"CEProbe 6.54 / 05AC:12A8 / cfg6 NCM 3/4 TCP first data and RST / SD\r\n");
#elif defined(NEXT653)
    add(L"CEProbe 6.53 / 05AC:12A8 / cfg6 NCM 3/4 TCP reply delivery / SD\r\n");
#elif defined(NEXT652)
    add(L"CEProbe 6.52 / 05AC:12A8 / cfg6 NCM 3/4 first TCP data / SD\r\n");
#elif defined(NEXT651)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.51 / 05AC:12A8 / cfg6 NCM 3/4 m4-mfi+pair-setup / SD\r\n");
#else
    add(L"CEProbe 6.51 / 05AC:12A8 / cfg6 NCM 3/4 m4-mfi+pair-setup\r\n");
#endif
#elif defined(NEXT650)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.50 / 05AC:12A8 / cfg6 NCM 3/4 ndseed+pair-setup / SD\r\n");
#else
    add(L"CEProbe 6.50 / 05AC:12A8 / cfg6 NCM 3/4 ndseed+pair-setup\r\n");
#endif
#elif defined(NEXT649)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.49 / 05AC:12A8 / cfg6 NCM 3/4 pair-setup / SD\r\n");
#else
    add(L"CEProbe 6.49 / 05AC:12A8 / cfg6 NCM 3/4 pair-setup\r\n");
#endif
#elif defined(NEXT648)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.48 / 05AC:12A8 / cfg6 NCM 3/4 postacc+rtsp / SD\r\n");
#else
    add(L"CEProbe 6.48 / 05AC:12A8 / cfg6 NCM 3/4 postacc+rtsp\r\n");
#endif
#elif defined(NEXT647)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.47 / 05AC:12A8 / cfg6 NCM 3/4 fe80::2+nonip / SD\r\n");
#else
    add(L"CEProbe 6.47 / 05AC:12A8 / cfg6 NCM 3/4 fe80::2+nonip\r\n");
#endif
#elif defined(NEXT646)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.46 / 05AC:12A8 / cfg6 NCM 3/4 ctrl+int87 / SD\r\n");
#else
    add(L"CEProbe 6.46 / 05AC:12A8 / cfg6 NCM 3/4 ctrl+int87\r\n");
#endif
#elif defined(NEXT645)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.45 / 05AC:12A8 / cfg6 NCM 3/4 lwIP sched / SD\r\n");
#else
    add(L"CEProbe 6.45 / 05AC:12A8 / cfg6 NCM 3/4 lwIP sched\r\n");
#endif
#elif defined(NEXT644)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.44 / 05AC:12A8 / cfg6 NCM 3/4 lwIP / SD\r\n");
#else
    add(L"CEProbe 6.44 / 05AC:12A8 / cfg6 NCM 3/4 lwIP\r\n");
#endif
#elif defined(NEXT643)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.43 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing / SD\r\n");
#else
    add(L"CEProbe 6.43 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing\r\n");
#endif
#elif defined(NEXT642)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.42 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing / SD\r\n");
#else
    add(L"CEProbe 6.42 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing\r\n");
#endif
#elif defined(NEXT641)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.41 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing / SD\r\n");
#else
    add(L"CEProbe 6.41 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing\r\n");
#endif
#elif defined(NEXT640)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.40 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing / SD\r\n");
#else
    add(L"CEProbe 6.40 / 05AC:12A8 / iAP2 mux + interface 5 lwIP timing\r\n");
#endif
#elif defined(NEXT637)
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    add(L"CEProbe 6.39 / 05AC:12A8 / iAP2 mux + interface 5 lwIP / SD\r\n");
#else
    add(L"CEProbe 6.39 / 05AC:12A8 / iAP2 mux + interface 5 lwIP\r\n");
#endif
#elif defined(NEXT629)
    add(L"CEProbe 6.29 / 05AC:12A8 / configuration 5 NCM 2/3 borrowed IN + immediate start\r\n");
#elif defined(NEXT628)
    add(L"CEProbe 6.28 / 05AC:12A8 / configuration 5 NCM 2/3 + immediate start\r\n");
#elif defined(NEXT627)
    add(L"CEProbe 6.27 / 05AC:12A8 / configuration 5 NCM ready-first + 30 s window\r\n");
#elif defined(NEXT626)
    add(L"CEProbe 6.26 / 05AC:12A8 / configuration 5 16-message window + DNS-SD names\r\n");
#elif defined(NEXT625)
    add(L"CEProbe 6.25 / 05AC:12A8 / configuration 5 16-message window + DNS-SD records\r\n");
#elif defined(NEXT624)
    add(L"CEProbe 6.24 / 05AC:12A8 / configuration 5 DNS-SD records\r\n");
#elif defined(NEXT623)
    add(L"CEProbe 6.23 / 05AC:12A8 / configuration 5 DNS-SD counts\r\n");
#elif defined(NEXT622)
    add(L"CEProbe 6.22 / 05AC:12A8 / configuration 5 DNS-SD SRV\r\n");
#elif defined(NEXT621)
    add(L"CEProbe 6.21 / 05AC:12A8 / configuration 5 IPv6 replies\r\n");
#elif defined(NEXT620)
    add(L"CEProbe 6.20 / 05AC:12A8 / configuration 5 MAC source A/B\r\n");
#elif defined(NEXT619)
    add(L"CEProbe 6.19 / 05AC:12A8 / configuration 5 MAC comparison\r\n");
#elif defined(NEXT618)
    add(L"CEProbe 6.18 / 05AC:12A8 / configuration 5 iAP2 v1 UIF A/B\r\n");
#elif defined(NEXT617)
    add(L"CEProbe 6.17 / 05AC:12A8 / configuration 5 iAP2 v1 NCM A/B\r\n");
#elif defined(NEXT616)
    add(L"CEProbe 6.16 / 05AC:12A8 / configuration 5 iAP2 v1 NCM pipe fix + MAC\r\n");
#elif defined(NEXT615)
    add(L"CEProbe 6.15 / 05AC:12A8 / configuration 5 iAP2 v1 NCM3 + 950.7.1\r\n");
#elif defined(NEXT614)
    add(L"CEProbe 6.14 / 05AC:12A8 / configuration 5 iAP2 v1 TCP + RTSP /info\r\n");
#elif defined(NEXT613)
    add(L"CEProbe 6.13 / 05AC:12A8 / configuration 5 iAP2 v1 timed start retry\r\n");
#elif defined(NEXT612)
    add(L"CEProbe 6.12 / 05AC:12A8 / configuration 5 iAP2 v1 NCM + iAP2 retry\r\n");
#elif defined(NEXT611)
    add(L"CEProbe 6.11 / 05AC:12A8 / configuration 5 iAP2 v1 NCM NA length fix\r\n");
#elif defined(NEXT610)
    add(L"CEProbe 6.10 / 05AC:12A8 / configuration 5 iAP2 v1 NCM IPv6 peer probe\r\n");
#elif defined(NEXT69)
    add(L"CEProbe 6.9 / 05AC:12A8 / configuration 5 iAP2 v1 mDNS announcement\r\n");
#elif defined(NEXT68)
    add(L"CEProbe 6.8 / 05AC:12A8 / configuration 5 iAP2 v1 mDNS service discovery\r\n");
#elif defined(NEXT67)
    add(L"CEProbe 6.7 / 05AC:12A8 / configuration 5 iAP2 v1 multicast Bonjour\r\n");
#elif defined(NEXT66)
    add(L"CEProbe 6.6 / 05AC:12A8 / configuration 5 iAP2 v1 NCM mDNS responder\r\n");
#elif defined(NEXT65)
    add(L"CEProbe 6.5 / 05AC:12A8 / configuration 5 iAP2 v1 NCM IPv6 listener\r\n");
#elif defined(NEXT64)
    add(L"CEProbe 6.4 / 05AC:12A8 / configuration 5 iAP2 v1 CarPlay start probe\r\n");
#elif defined(NEXT63)
    add(L"CEProbe 6.3 / 05AC:12A8 / configuration 5 iAP2 v1 post-subscription trace\r\n");
#elif defined(NEXT62)
    add(L"CEProbe 6.2 / 05AC:12A8 / configuration 5 iAP2 v1 CarPlay availability\r\n");
#elif defined(NEXT61)
    add(L"CEProbe 6.1 / 05AC:12A8 / configuration 5 iAP2 v1 DiPlay identification fields\r\n");
#elif defined(NEXT60)
    add(L"CEProbe 6.0 / 05AC:12A8 / configuration 5 iAP2 v1 post-auth identification\r\n");
#elif defined(V1AUTH59)
    add(L"CEProbe 5.9 / 05AC:12A8 / configuration 5 iAP2 control session v1 MFi authentication\r\n");
#elif defined(V158)
    add(L"CEProbe 5.8 / 05AC:12A8 / configuration 5 iAP2 control session v1 first message\r\n");
#elif defined(POWER57)
    add(L"CEProbe 5.7 / 05AC:12A8 / configuration 5 iAP2 power status capability test\r\n");
#elif defined(CAPS56)
    add(L"CEProbe 5.6 / 05AC:12A8 / configuration 5 iAP2 identification message lists\r\n");
#elif defined(MFI55)
    add(L"CEProbe 5.5 / 05AC:12A8 / configuration 5 iAP2 identification + DiPlay MFi authentication\r\n");
#elif defined(POST54)
    add(L"CEProbe 5.4 / 05AC:12A8 / configuration 5 USB post-switch profiles and iAP2 identification\r\n");
#elif defined(INIT53)
    add(L"CEProbe 5.3 / 05AC:12A8 / configuration 5 USB initial profiles and iAP2 identification\r\n");
#elif defined(DESC52)
    add(L"CEProbe 5.2 / 05AC:12A8 / configuration 5 iAP2 identification with power fields\r\n");
#elif defined(IDENT51)
    add(L"CEProbe 5.1 / 05AC:12A8 / configuration 5 iAP2 identification only\r\n");
#elif defined(CSM50)
    add(L"CEProbe 5.0 / 05AC:12A8 / configuration 5 iAP2 first control receive\r\n");
#elif defined(ISYN49)
    add(L"CEProbe 4.9 / 05AC:12A8 / configuration 5 iAP2 link sync + passive NCM\r\n");
#elif defined(KTLS48)
    add(L"CEProbe 4.8 / 05AC:12A8 / configuration 5 CarKit TLS + passive NCM\r\n");
#elif defined(KIT47)
    add(L"CEProbe 4.7 / 05AC:12A8 / configuration 5 CarKit StartService + passive NCM\r\n");
#elif defined(PAIR46)
    add(L"CEProbe 4.6 / 05AC:12A8 / configuration 5 Lockdown Pair + TLS 1.2 + encrypted QueryType\r\n");
#elif defined(PUBLIC40)
    add(L"CEProbe 4.0 / 05AC:12A8 / configuration 5 DevicePublicKey format only\r\n");
#elif defined(FLOW44)
    add(L"CEProbe 4.4 / 05AC:12A8 / configuration 5 two QueryType requests over one stream\r\n");
#elif defined(CONTROL39)
    add(L"CEProbe 3.9 / 05AC:12A8 / configuration 5 Lockdown QueryType with NCM 3 open\r\n");
#elif defined(COEX29)
    add(L"CEProbe 2.9 / 05AC:12A8 / configuration 5 USBMUX between NCM reads\r\n");
#elif defined(COMBO28)
    add(L"CEProbe 2.8 / 05AC:12A8 / configuration 5 NCM then USBMUX\r\n");
#elif defined(RECORD27)
    add(L"CEProbe 2.7 / 05AC:12A8 / passive mDNS record categories\r\n");
#elif defined(DNS26)
    add(L"CEProbe 2.6 / 05AC:12A8 / passive mDNS service types\r\n");
#elif defined(RETRY38)
    add(L"CEProbe 3.8 / 05AC:12A8 / USB sequential local mDNS queries with NS retry and mismatch diagnostics\r\n");
#elif defined(ORDER34)
    add(L"CEProbe 3.4 / 05AC:12A8 / USB up to two sequential local mDNS queries requesting unicast\r\n");
#elif defined(SPLIT33)
    add(L"CEProbe 3.3 / 05AC:12A8 / USB two local mDNS queries requesting unicast\r\n");
#elif defined(DETAIL32)
    add(L"CEProbe 3.2 / 05AC:12A8 / USB one local mDNS query requesting unicast\r\n");
#elif defined(DIRECT31)
    add(L"CEProbe 3.1 / 05AC:12A8 / USB one local mDNS query requesting unicast\r\n");
#elif defined(ASK30)
    add(L"CEProbe 3.0 / 05AC:12A8 / USB one local mDNS query\r\n");
#elif defined(ND25)
    add(L"CEProbe 2.5 / 05AC:12A8 / USB IPv6 neighbor verification\r\n");
#elif defined(NET634)
#if defined(NET636)
    add(L"CEProbe 6.36 / 05AC:12A8 / lwIP NCM 5 IPv6 TCP 30 s\r\n");
#elif defined(NET635)
    add(L"CEProbe 6.35 / 05AC:12A8 / lwIP NCM 5 IPv6 TCP 30 s\r\n");
#else
    add(L"CEProbe 6.34 / 05AC:12A8 / lwIP NCM 5 IPv6 TCP 30 s\r\n");
#endif
#elif defined(PASSIVE630)
    add(L"CEProbe 6.30 / 05AC:12A8 / passive NCM 5 IPv6 TCP 30 s\r\n");
#elif defined(TRAFFIC24)
    add(L"CEProbe 2.4 / 05AC:12A8 / passive IPv6 counters\r\n");
#elif defined(WAIT23)
    add(L"CEProbe 2.3 / 05AC:12A8 / NCM passive receive, separate timers\r\n");
#elif defined(RX22)
    add(L"CEProbe 2.2 / 05AC:12A8 / NCM passive receive\r\n");
#elif defined(NTB21)
    add(L"CEProbe 2.1 / 05AC:12A8 / configuration 5 and NCM parameters\r\n");
#elif defined(SWITCH20)
    add(L"CEProbe 2.0 / 05AC:12A8 / one optional mode 4 request\r\n");
#elif defined(MODE19)
    add(L"CEProbe 1.9 / 05AC:12A8 / USB configuration descriptors and GET_MODE\r\n");
#else
    add(L"CEProbe 1.8 / 05AC:12A8 / QueryType only\r\n");
#endif
    field(L"oldRemoved=",gate->removed); field(L" oldUnconfirmed=",gate->skipped); add(L"\r\n");
#elif defined(LINK17)
    add(L"CEProbe 1.7 / 05AC:12A8 / USBMUX v2 control connection\r\n");
#elif defined(HELLO16)
    add(L"CEProbe 1.6 / 05AC:12A8 / one USBMUX version exchange\r\n");
#else
    add(L"CEProbe " VERSION_TEXT L" / 05AC:12A8 / cached USB config only\r\n");
#endif
    add(L"Launcher exited; drive marker OK\r\n");
#ifdef NEXT681
    /* Device names are not diagnostics. Bound even a full inventory. */
    U usbCount681=0;
    for(U i=0;i<initial.count;i++)if(initial.list[i].usb)usbCount681++;
    field(L"localUsbCount=",usbCount681);add(L"\r\n");
#else
    for(U i=0;i<initial.count;i++) if(initial.list[i].usb) log_device(initial.list+i);
#endif
#ifdef ROUTE15
    host15();
#endif
    return 1;
}
static void release_dll(void) {
    if(pinned) { CloseHandle(pinned); pinned=0; }
#ifdef MATCH14
    if(offer14) return;
#endif
    if(!owned12 && !dllGone && state12()==ABSENT12 && matches(DLL12,observer12,sizeof(observer12)))
        dllGone=!!remove12(DLL12);
}
static void restore(void) {
#if defined(NEXT685) && !defined(NEXT686)
    U hadSession685 = snap && (snap->step || session20()->after.step);
#endif
    if(snap) snap->gate=0;
#if defined(NEXT685) && !defined(NEXT686)
    /* Keep the temporary Apple client registered while the phone is still
       attached. Removing it here makes WinCE re-enumerate the composite
       device without a driver and shows the driver-name prompt. The next
       launch, after the phone is removed, cleans this owned rule. */
    if(snap && hadSession685) {
        clean=0u; regcode=0u; deferredCleanup685=1u;
        release_dll();
        return;
    }
#endif
    if(owned12 && withdraw12(unmarked12)) owned12=0;
    if(!owned12) {
        // Absence is checked independently of RegDeleteKey's return value.
        clean=state12()==ABSENT12;
        if(clean) {
            regcode=0;
#ifdef NEXT688
            changed21=0u;
            wrote15=0u;
            verified15=0u;
#endif
        }
    }
#ifndef NEXT681
    field(L"RuleAbsent=",clean); field(L" cleanupCode=",regcode); add(L"\r\n");
#endif
    release_dll();
#ifdef NEXT682
    if(clean) regcode=0;
#endif
}
static void video_shutdown(void) {
#ifdef PAIR46
    prep46_wipe_all();
#ifdef NEXT684
    pair684_wipe_pending();
    if(snap) wipe46(&session20()->pairOut684,sizeof(session20()->pairOut684));
#endif
    if(snap) wipe46(&session20()->pairPre,sizeof(session20()->pairPre));
    preWiped46=all_zero46((const volatile B*)&prep46,sizeof(prep46)) &&
#ifdef NEXT684
               all_zero46((const volatile B*)&pair684Pending,sizeof(pair684Pending)) &&
               (!snap || all_zero46((const volatile B*)&session20()->pairOut684,sizeof(session20()->pairOut684))) &&
#endif
               (!snap || all_zero46((const volatile B*)&session20()->pairPre,sizeof(session20()->pairPre)));
#endif
#ifdef SWITCH20
    if(snap) { snap->mode.stop=1; session20()->after.mode.stop=1; }
#endif
#ifdef MATCH14
    offer14=0;
#endif
#ifdef NEXT683
    if(vid680.ring) { vid680.ring->stop_flag=1u; vid680_barrier(); }
    aud683_stop();
    vid683_async_stop();
#endif
#ifdef NEXT681
    if(vid680.ring)ui681_finish();
#endif
#ifdef NEXT680
    vid680_teardown();
#endif
    if(owned12) restore();
    if(owned12) problem=L"未确认撤销，请断开手机。重进导航仅清理并拍照。";
    if(snap) { UnmapViewOfFile(snap); snap=0; }
    if(liveMap) { CloseHandle(liveMap); liveMap=0; }
    release_dll();
}
static void video_report(void) {}
static U got,status12,cfg12,net12;
static const C *verdict(void) {
#ifdef PAIR46
    if(prepFail46) return L"临时密钥生成失败，请保存报告";
#endif
    if(!clean && attempted) return L"未确认撤销，请勿再接手机";
    if(!armed) return L"未启用，请带回报告";
    if(!got) return L"未收到完整回调";
    if(status12!=VALID12) return L"已回调，配置读取未完成";
#ifdef MODE19
#ifdef NEXT683
    if(!snap) return L"连接已结束，可保存报告或返回主页";
#endif
    const Mode19 *m=&snap->mode;
    if(m->cleanup) return L"USB 释放有异常，请拍照并保存";
    if(m->result==9) return L"已停止 USB 检测";
    if(m->result!=1 && m->op!=3) return L"配置读取未完成，请保存报告";
    for(U j=0;j<8;j++) if(m->rows[j].features&2)
        return L"发现 NCM 接口标识，请保存报告";
#ifdef SWITCH20
    if(session20()->attempted) return transition20();
#ifdef NTB21
    if(session20()->prefStage) return L"配置偏好未确认，未切换模式";
#endif
    return m->result==1?L"条件不符，未请求模式切换":L"已读配置，模式查询未完成";
#else
    return m->result==1?L"当前各配置均未见 NCM 接口":L"已读配置，模式查询未完成";
#endif
#elif defined(HELLO16)
    if(snap->hello.cleanup) return L"USB 释放有异常，请拍照并保存";
#ifdef LINK17
    if(snap->hello.result==1) {
        switch(snap->link.result) {
#ifdef TYPE18
        case 1:
            switch(snap->query.result) {
            case 1: return L"已确认 iPhone 控制服务";
            case 3: return L"服务查询超时，请保存报告";
            case 6: return L"手机返回错误，请保存报告";
            case 8: return L"收到二进制回复，请保存报告";
            case 9: return L"已停止服务查询";
            default: return L"未确认服务类型，请保存报告";
            }
#else
        case 1: return L"控制端口已回应，已发送关闭";
#endif
        case 3: return L"控制连接超时，请保存报告";
        case 6: return L"手机拒绝连接，请保存报告";
        case 9: return L"已停止控制连接测试";
        case 0: return L"版本不适用，未连接控制端口";
        default: return L"控制连接未完成，请保存报告";
        }
    }
#endif
    if(snap->hello.result==1)
        return snap->hello.major==2?L"收到 USBMUX v2 版本回复":L"收到 USBMUX v1 版本回复";
    if(snap->hello.result==9) return L"已停止版本测试";
    if(snap->hello.result==15) return L"版本请求已发送，接收超时";
    if(snap->hello.result<=6) return L"条件不符，未发送版本请求";
    return L"未确认版本回复，请保存报告";
#elif defined(ROUTE15)
    if(mux15 && ncm15) return L"发现 USBMUX 和 NCM 接口";
    if(mux15) return cfg12==3?L"配置 3，发现 USBMUX 接口":L"发现 USBMUX 接口";
    if(ncm15) return L"发现 NCM 接口，未确认 USBMUX";
    if(cfg12==1) return L"仍是配置 1，未确认 USBMUX";
    return L"已读取配置，未确认 USBMUX";
#else
#ifdef MATCH14
    if(ptp14 && bound14==2 && cfg12==1) return L"照片接口对照成功，配置 1";
    if(!ptp14 && bound14==1 && net12==1) return L"配置 4，已确认网络接口标识";
    if(!ptp14 && cfg12==4) return L"配置 4，需核对接口绑定";
#endif
    if(net12==1) return L"配置 4，已确认网络接口标识";
    if(cfg12==4) return L"配置 4，接口标识待核实";
    if(cfg12==3) return L"已读取配置 3";
    if(cfg12==2) return L"已读取配置 2";
    if(cfg12==1) return L"已读取配置 1";
    return L"已读取其他配置";
#endif
}
#if defined(CFG13) && !defined(ROUTE15)
static void interfaces13(void) {
    field(L"headerLen=",snap->headerLen); field(L" headerType=",snap->headerType);
    field(L" profileMatch=",snap->profile); field(L" lookup=",snap->lookup);
    field(L" twoEndpointAltMask=",snap->altMask); add(L"\r\n");
    for(U i=0;i<5;i++) {
        const Function13 *item=&snap->functions[i];
        if(!item->result) continue;
        field(L"queryIF=",i>2?2:i); field(L" alt=",i>2?i-2:0);
        field(L" result=",item->result); field(L" bytes=",item->bytes);
        field(L" len=",item->length); field(L" type=",item->type);
        if(item->result==1) {
            field(L" class=",item->cls); field(L" sub=",item->sub);
            field(L" proto=",item->protocol); field(L" endpoints=",item->endpoints);
        }
        add(L"\r\n");
    }
}
#endif
static void finish12(U h,const C *reason) {
    if(playing) KillTimer(h,2);
#ifdef NEXT680
    KillTimer(h,3);
#ifdef NEXT683
#ifdef NEXT684
    /* Callback completion is observable; it is not proof of physical unplug. */
    U autoEnd684=!stopping23 && snap && session20()->after.gate==DONE12;
    if(autoEnd684 && vid680.ring) vid680.ring->cfg684.unplug_exits=1u;
    if(snap) {
        Session20 *x684=session20();
        pair684_commit_if_ready(x684);
        if(x684->pairFallback684 && !pairWrote684) (void)pair684_forget();
    }
#endif
    if(vid680.ring) { vid680.ring->stop_flag=1u; vid680_barrier(); }
    aud683_stop();
    vid683_async_stop();
#endif
#ifdef NEXT681
    ui681_finish();
#endif
    vid680_teardown();
#elif defined(NEXT679)
    KillTimer(h,3);
    vid679_teardown();
#endif
    playing=0;
#ifdef PAIR46
#ifdef NEXT684
    pair684_wipe_pending();
    if(snap) wipe46(&session20()->pairOut684,sizeof(session20()->pairOut684));
#endif
    prep46_wipe_all();
    if(snap) wipe46(&session20()->pairPre,sizeof(session20()->pairPre));
    preWiped46=all_zero46((const volatile B*)&prep46,sizeof(prep46)) &&
#ifdef NEXT684
               all_zero46((const volatile B*)&pair684Pending,sizeof(pair684Pending)) &&
               (!snap || all_zero46((const volatile B*)&session20()->pairOut684,sizeof(session20()->pairOut684))) &&
#endif
               (!snap || all_zero46((const volatile B*)&session20()->pairPre,sizeof(session20()->pairPre)));
#endif
    add(L"Finish="); add(reason); field(L" armed=",armed);
    field(L" elapsedMs=",GetTickCount()-started); add(L"\r\n");
#ifdef PAIR46
    if(!snap) {
        field(L"prep46=",prepDone46 && !prepFail46);
        field(L" rootBits=",prepRootBits46); field(L" rootMs=",prepRootMs46);
        field(L" hostMs=",prepHostMs46); field(L" prepCertMs=",prepCertMs46);
        field(L" provErr=",prepProvErr46); field(L" rootDer=",prepRootDerLen46);
        field(L" hostDer=",prepHostDerLen46); add(L"\r\n");
#ifdef MFI55
        field(L"authPrep=",prepAuthReady55); field(L" authPrepCert=",prepAuthCertLen55);
        field(L" authPrepErr=",prepAuthErr55); add(L"\r\n");
#endif
        field(L"wipe46=",1); field(L" dllWiped=",0); field(L" preWiped=",preWiped46); add(L"\r\n");
    }
#endif
    if(snap) {
        got=snap->gate==DONE12;
        snap->gate=0;
        status12=snap->status; cfg12=snap->config; net12=snap->net;
        field(L"complete=",got); field(L" step=",snap->step); field(L" status=",status12);
        field(L" apiBytes=",snap->apiBytes); field(L" deviceBytes=",snap->deviceBytes);
        field(L" configBytes=",snap->configBytes); add(L"\r\n");
        field(L"configs=",snap->configs); field(L" deviceClass=",snap->deviceClass);
        field(L" active=",cfg12); field(L" interfaces=",snap->interfaces);
        field(L" totalBytes=",snap->total);
#ifdef ROUTE15
        add(L"\r\n");
        if(got && status12==VALID12) interfaces15();
#ifdef MODE19
        const Mode19 *m=&snap->mode;
        field(L"scan=",m->result); field(L" op=",m->op); field(L" index=",m->index);
        field(L" bytes=",m->count); field(L" usbError=",m->usb); field(L" osError=",m->os);
        field(L" ioCleanup=",m->cleanup); add(L"\r\n");
        for(U j=0;j<8;j++) {
            const Config19 *r=m->rows+j;
            if(!r->value) continue;
            field(L"cfgIndex=",j); field(L" value=",r->value); field(L" length=",r->length);
            field(L" interfaces=",r->interfaces); field(L" muxBulk=",r->features&1);
            field(L" ncmControl=",!!(r->features&2)); field(L" cdcDataBulk=",!!(r->features&4));
            field(L" iphethBulk=",!!(r->features&8)); add(L"\r\n");
        }
        if(m->result==1) {
            field(L"modeReply=",m->reply[0]);
            for(U j=1;j<4;j++) field(L",",m->reply[j]);
            add(L"\r\n");
        }
#ifdef SWITCH20
#ifdef NEXT681
        /* report20 only reads a stopped snapshot and writes this buffer. Leave
           space for cleanup/footer; retry losslessly before any card I/O. */
        U cursor681=len;
        report20();
        if(len>LIMIT-512u) {
            len=cursor681;
            useCompact681=1;
            report20();
            useCompact681=0;
        }
#else
        report20();
#endif
#endif
#elif defined(HELLO16)
        const Hello16 *v=&snap->hello;
        field(L"hello=",v->result); field(L" epBytes=",v->epBytes);
        field(L" inAddr=",v->inAddr); field(L" outAddr=",v->outAddr);
        field(L" maxPacket=",v->packet); add(L"\r\n");
        field(L"tx=",v->tx); field(L" rx=",v->rx); field(L" usbError=",v->usbError);
        field(L" osError=",v->osError); field(L" major=",v->major); field(L" minor=",v->minor);
        field(L" ioCleanup=",v->cleanup); add(L"\r\n");
#ifdef LINK17
        const Link17 *l=&snap->link;
        field(L"link=",l->result); field(L" stage=",l->stage); field(L" io=",l->io);
        field(L" linkTx=",l->tx); field(L" linkRx=",l->rx); field(L" reads=",l->reads);
        field(L" controls=",l->control); field(L" flags=",l->flags); add(L"\r\n");
#ifdef TYPE18
        const Query18 *q=&snap->query;
        field(L"query=",q->result); field(L" queryStage=",q->stage); field(L" queryIo=",q->io);
        field(L" queryTx=",q->tx); field(L" queryRx=",q->rx); field(L" queryReads=",q->reads);
        field(L" plistBytes=",q->body); field(L" closeSent=",q->closed); add(L"\r\n");
#endif
#endif
#endif
#else
        field(L" netCheck=",net12); add(L"\r\n");
#ifdef CFG13
        interfaces13();
#endif
#endif
#ifdef MATCH14
        bound14=snap->boundKind;
        field(L"boundKind=",bound14); field(L" boundSize=",snap->boundSize);
        field(L" boundIF=",snap->boundNumber); field(L" boundAlt=",snap->boundAlt);
        field(L" cachedHeaderMask=",snap->cacheMask); add(L"\r\n");
        // Only offer the control if A timed out without a partial callback.
        offer14=offer14 && !got && !snap->step;
#endif
    }
    restore();
#ifdef MATCH14
    if(offer14 && clean && !owned12) {
        UnmapViewOfFile(snap); snap=0;
        CloseHandle(liveMap); liveMap=0;
        phase=BETWEEN14; waitStart14=GetTickCount();
        note=L"网络匹配已撤销。先不要插回 U 盘。";
        InvalidateRect(h,0,0);
        return;
    }
    offer14=0;
#endif
    phase=RETURN_DISK;
#ifdef NEXT681
    ui681_cut(); /* Ignore messages still queued from rendering / cleanup. */
#endif
#ifdef NEXT683
    savedReportLen683=len;
    savedReportClean683=clean;
    hasReport683=1u;
    if(returnHomeAfterStop683==2u) {
        returnHomeAfterStop683=0u;
        release_session_map683();
        DestroyWindow(h);
        return;
    }
    if(returnHomeAfterStop683==1u) {
        returnHomeAfterStop683=0u;
        release_session_map683();
        phase=REMOVE;
        ui681.page=PAGE683_HOME;
        note=clean?L"已安全断开，保持主机端线不动，插拔手机端即可再连。":L"未确认撤销，请先断开手机。";
        InvalidateRect(h,0,0);
        return;
    }
#ifdef NEXT688
    if(returnHomeAfterStop683==3u) {
        returnHomeAfterStop683=0u;
        release_session_map683();
        phase=REMOVE;
        ui681.page=PAGE683_SETTINGS;
        note=0;
        InvalidateRect(h,0,0);
        return;
    }
#endif
    ui681.page=PAGE683_RETURN;
#ifdef NEXT684
#ifdef NEXT695
    if(autoEnd684 && !menuSave684 && settings683.standbyMode && settings683.permanentMode && clean) {
        release_session_map683();
        phase=REMOVE;
        ui681.page=PAGE683_HOME;
        note=0;
        ui695PrevPhone=0u;
        ui695PrevVidActive=0u;
        ui695UserHiddenSession=0u;
        ui695RearmPending=1u;
        ui695RearmTries=0u;
        ui695RearmAt=GetTickCount()+800u;
        ui695_hide_to_standby(h,0u);
        return;
    }
#endif
    if(autoEnd684 || menuSave684) {
        menuSave684=0u;
        ui684_export(h,autoEnd684);
        return;
    }
    note=clean?L"已安全结束，可保存本次诊断报告或返回主页。":L"保存后请重进导航，选择清理。";
    ui681_redraw();
#endif
#endif
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    note=clean?L"已核对无临时匹配项，保存后再退出。":L"保存后请重进导航，选择清理。";
#else
    note=clean?L"已核对无临时匹配项。插回后请等几秒。":L"保存后请重进导航，选择清理。";
#endif
    InvalidateRect(h,0,0);
}
#ifdef NEXT683
static int ensure_dll683(void) {
    if(matches(DLL12,observer12,sizeof(observer12))) return 1;
    U f=CreateFileW(DLL12,0x40000000,0,0,1,0x80,0);
    if(f==BAD) return 0;
    U n=0,ok=WriteFile(f,observer12,sizeof(observer12),&n,0) && n==sizeof(observer12);
    if(!CloseHandle(f) || !ok) return 0;
    if(!matches(DLL12,observer12,sizeof(observer12))) return 0;
    dllGone=0;
    return 1;
}
static void save_report683(U h) {
    (void)h;
    if(!clean && owned12) restore();
    if(clean) regcode=0;
    U baseLen=hasReport683?savedReportLen683:len;
    len=baseLen;
    field(L"RuleAbsent=",clean); field(L" cleanupCode=",regcode); add(L"\r\n");
    field(L"dllRemoved=",dllGone);
    add(L"\r\nFull CarPlay diagnostics. Phone effect not measured.\r\n[END]\r\n");
    save_usb();
    len=baseLen;
}
static void release_session_map683(void) {
    if(snap) { UnmapViewOfFile(snap); snap=0; }
    if(liveMap) { CloseHandle(liveMap); liveMap=0; }
}
static void reconnect_reset683(U h) {
    release_session_map683();
    got=status12=cfg12=net12=armed=attempted=clean=0;
#ifdef NEXT688
    if(!owned12) {
        changed21=0u;
        wrote15=0u;
        verified15=0u;
    }
#endif
#ifdef NEXT685
    deferredCleanup685=0u;
#endif
    firstSeen23=secondSeen23=firstAt23=secondAt23=stopping23=waiting20=wait20=0;
    stopAt23=stopStep23=stopSlot23=0;
    stopCause23=0;
    returnHomeAfterStop683=0;
#ifdef NEXT684
    ui684_cancel_auto_home(h);
    menuSave684=hasReport683=savedReportLen683=savedReportClean683=0u;
    pairWrote684=0u;
    prepProvErr46=0u;
    vid680_wipe_mem(&cfgResult684,sizeof(cfgResult684));
#endif
    prepDone46=prepFail46=0;
    prep59AuthLoaded=0;
    prep59_auth_early();
    len=0;
    put(0xfeff);
#ifdef NEXT697
    add(L"CEProbe 6.97 / 05AC:12A8 / boot-diag + short-drag + cvr-cost / SD\r\n");
#elif defined(NEXT696)
    add(L"CEProbe 6.96 / 05AC:12A8 / armv6-simd + boot-autostart + bt-default + pad-touch + cvr-2buf / SD\r\n");
#elif defined(NEXT695)
    add(L"CEProbe 6.95 / 05AC:12A8 / standby-autostart + usb-bt-wake + zcopy-prewait + sync-lock / SD\r\n");
#elif defined(NEXT694)
    add(L"CEProbe 6.94 / 05AC:12A8 / touch-unstarve + res400-sync + timer5ms + aud-pool / SD\r\n");
#elif defined(NEXT693)
    add(L"CEProbe 6.93 / 05AC:12A8 / cvrwait-fix + periodic-idr + aud-pool + 400x240 + autostart0 / SD\r\n");
#elif defined(NEXT692)
    add(L"CEProbe 6.92 / 05AC:12A8 / multi-phone + caps-fix + 16k-fast-sync + swar2 / SD\r\n");
#elif defined(NEXT691)
    add(L"CEProbe 6.91 / 05AC:12A8 / usb-replug-fix + sync-32k-default + swar-v5 / SD\r\n");
#elif defined(NEXT690)
    add(L"CEProbe 6.90 / 05AC:12A8 / swar-v5-dec + smooth-bp + fast-blit / SD\r\n");
#elif defined(NEXT689)
    add(L"CEProbe 6.89 / 05AC:12A8 / zero-drop-ring + smooth-audio + bt-mode / SD\r\n");
#elif defined(NEXT688)
    add(L"CEProbe 6.88 / 05AC:12A8 / scalar-v5 + audio-fix + usb-replug + cfg-store / SD\r\n");
#elif defined(NEXT687)
    add(L"CEProbe 6.87 / 05AC:12A8 / res-select + tcp-bp + audio-diag + usb-accept / SD\r\n");
#elif defined(NEXT686)
    add(L"CEProbe 6.86 / 05AC:12A8 / low-res 480x288 + audio-take + usb-prompt / SD\r\n");
#elif defined(NEXT685)
    add(L"CEProbe 6.85 / 05AC:12A8 / cfg6 NCM 3/4 carplay + fast-dec + gop-guard + audio-fix + usb-install / SD\r\n");
#elif defined(NEXT684)
    add(L"CEProbe 6.84 / 05AC:12A8 / cfg6 NCM 3/4 carplay + fast-dec + gop-guard + audio-mode + pair-cache / SD\r\n");
#else
    add(L"CEProbe 6.83 / 05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD\r\n");
#endif
    field(L"oldRemoved=",gate->removed); field(L" oldUnconfirmed=",gate->skipped); add(L"\r\n");
    add(L"Launcher exited; drive marker OK\r\n");
    U usbCount683=0;
    for(U i=0;i<initial.count;i++) if(initial.list[i].usb) usbCount683++;
    field(L"localUsbCount=",usbCount683); add(L"\r\n");
    host15();
    field(L"Empty active=",empty.count); add(L" mass=0\r\n");
    selectedMode617=1u;
    field(L"selectedMode=",selectedMode617); add(L"\r\n");
    started=GetTickCount();
#ifdef NEXT684
    if(pair684_load_into_prep()) {
        ui681.page=PAGE683_CONNECTING;
        note=0;
        start12(h);
        InvalidateRect(h,0,0);
        return;
    }
#endif
    phase=PREPARE46; prepTickPhase46=1;
    ui681.page=PAGE683_CONNECTING;
    note=0;
    if(!SetTimer(h,2,20,0)) { finish12(h,L"timerFailed"); return; }
    playing=1;
    InvalidateRect(h,0,0);
}
#endif
static void start12(U h) {
#ifdef NEXT683
    if(!ensure_dll683()) { finish12(h,L"missingDLL"); return; }
#endif
#ifdef MATCH14
    add(ptp14?L"[B 6_1_1]\r\n":L"[A 255_253_1]\r\n");
    clean=armed=got=status12=cfg12=net12=bound14=0;
#ifdef NEXT685
    deferredCleanup685=0u;
#endif
#endif
    attempted=1;
    started=GetTickCount();
    // Hold a read-only share through the load window to disallow writes.
    U fd=CreateFileW(DLL12,0x80000000,1,0,3,0x80,0);
    if(fd==BAD) { finish12(h,L"missingDLL"); return; }
    pinned=fd;
    if(!matches(DLL12,observer12,sizeof(observer12))) { finish12(h,L"dllMismatch"); return; }
    liveMap=CreateFileMappingW(BAD,0,4,0,LIVE_BYTES,LIVE_MAP);
    if(liveMap) snap=MapViewOfFile(liveMap,2,0,0,LIVE_BYTES);
    if(!snap) { finish12(h,L"mappingFailed"); return; }
#ifdef SWITCH20
    U conflict=0;
    const volatile unsigned char *bytes=(const volatile unsigned char*)snap;
    for(U j=0;j<LIVE_BYTES;j++) if(bytes[j]) { conflict=1; break; }
    if(conflict) {
#else
    if(snap->gate || snap->step || snap->status) {
#endif
        UnmapViewOfFile(snap); snap=0;
        finish12(h,L"busy"); return;
    }
    if(!SetTimer(h,2,500,0)) { finish12(h,L"timerFailed"); return; }
#ifdef NEXT681
    ui681_start(h);
    if(!vid680_open_ring()) { finish12(h,L"videoMapFailed"); return; }
#ifdef NEXT683
    ui683_sync_cfg(0);
    if(aud683_open_ring(settings683.audioEnabled)) aud683_start_worker();
    (void)vid683_async_start(settings683.asyncDecode);
#endif
#ifdef NEXT694
    if(!SetTimer(h,3,5,0)) { finish12(h,L"videoTimerFailed"); return; }
#elif defined(NEXT690)
    if(!SetTimer(h,3,10,0)) { finish12(h,L"videoTimerFailed"); return; }
#else
    if(!SetTimer(h,3,16,0)) { finish12(h,L"videoTimerFailed"); return; }
#endif
#elif defined(NEXT680)
    if(vid680_open_ring()) SetTimer(h,3,16,0);
#elif defined(NEXT679)
    if(vid679_open_ring()) SetTimer(h,3,30,0);
#endif
    playing=1;
#ifdef PAIR46
#ifdef NEXT617
    session20()->pair.ncmMode=selectedMode617;
#endif
    session20()->pairPre=prep46.pre;
    prep46_wipe_all();
#endif
    snap->gate=OPEN12;
    armed=arm12();
    field(L"registrationStep=",regstep); field(L" error=",regcode); add(L"\r\n");
#ifdef ROUTE15
    field(L"preferred=3 preferenceVerified=",verified15); add(L"\r\n");
#endif
    if(!armed) { finish12(h,L"registrationFailed"); return; }
    remaining=WAIT_SECONDS; phase=WAIT_PHONE;
}
#ifndef NEXT683
static void paint(U dc) {
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    fill(dc,38,23,44,61,AQUA);
    text(dc,48,10,286,76,BRIGHT,big,L"CEProbe  " VERSION_TEXT);
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
    text(dc,300,12,768,72,DIM,small,L"SD 卡   /   USB 网络单轮测试");
#elif defined(NEXT621)
    text(dc,300,12,768,72,DIM,small,L"IPv6   /   单轮回应核对");
#elif defined(NEXT620)
    text(dc,300,12,768,72,DIM,small,selectedMode617==1?L"A  /  地址来源 2  /  通路 5":
         selectedMode617==2?L"B  /  地址来源 4  /  通路 5":L"USB   /   地址来源对照");
#elif defined(NEXT619)
    text(dc,300,12,768,72,DIM,small,L"USB   /   接口 2 与 4 地址核对");
#elif defined(NEXT618)
    text(dc,300,12,768,72,DIM,small,selectedMode617==1?L"A 轮   /   声明 3   /   通路 5":
         selectedMode617==2?L"B 轮   /   声明 5   /   通路 5":L"iPhone   /   接口声明对照");
#elif defined(NEXT617)
    text(dc,300,12,768,72,DIM,small,selectedMode617==1?L"A 轮   /   USB 网络接口 3":
         selectedMode617==2?L"B 轮   /   USB 网络接口 5":L"iPhone   /   USB 网络对照");
#elif defined(DESC52)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 iAP2 设备识别");
#elif defined(IDENT51)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 iAP2 设备识别");
#elif defined(CSM50)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 iAP2 控制接收");
#elif defined(ISYN49)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 iAP2 同步");
#elif defined(KTLS48)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 CarKit TLS");
#elif defined(KIT47)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 CarKit 检查");
#elif defined(PAIR46)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配对与 TLS 1.2 验证");
#elif defined(PUBLIC40)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   设备公钥格式验证");
#elif defined(FLOW44)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   连续分段查询");
#elif defined(CONTROL39)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   有线控制验证");
#elif defined(COEX29)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   NCM 与 USBMUX");
#elif defined(COMBO28)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   NCM 与 USBMUX");
#elif defined(RECORD27)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   mDNS 记录类型");
#elif defined(DNS26)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   mDNS 服务类型");
#elif defined(RETRY38)
    text(dc,310,12,768,72,DIM,small,L"iPhone   /   mDNS 重试查询");
#elif defined(ORDER34)
    text(dc,310,12,768,72,DIM,small,L"iPhone   /   mDNS 服务查询");
#elif defined(SPLIT33)
    text(dc,310,12,768,72,DIM,small,L"iPhone   /   mDNS 服务查询");
#elif defined(DETAIL32)
    text(dc,310,12,768,72,DIM,small,L"iPhone   /   mDNS 服务查询");
#elif defined(DIRECT31)
    text(dc,310,12,768,72,DIM,small,L"iPhone   /   mDNS 服务查询");
#elif defined(ASK30)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   mDNS 服务查询");
#elif defined(ND25)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   IPv6 双向验证");
#elif defined(NET634)
    text(dc,300,12,768,72,DIM,small,L"接口 5   /   网络接收 30 秒");
#elif defined(PASSIVE630)
    text(dc,300,12,768,72,DIM,small,L"接口 5   /   被动观察 30 秒");
#elif defined(TRAFFIC24)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   IPv6 接收统计");
#elif defined(WAIT23)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   NCM 接收计时");
#elif defined(RX22)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   NCM 数据接收");
#elif defined(NTB21)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   配置 5 与 NCM 参数");
#elif defined(SWITCH20)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   USB 模式与 NCM");
#elif defined(MODE19)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   USB 配置与模式");
#elif defined(TYPE18)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   服务类型查询");
#elif defined(LINK17)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   控制连接测试");
#elif defined(HELLO16)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   USBMUX 版本握手");
#elif defined(ROUTE15)
    text(dc,300,12,768,72,DIM,small,L"iPhone   /   USBMUX 与 NCM");
#elif defined(MATCH14)
    text(dc,300,12,768,72,DIM,small,ptp14?L"B    /    照片接口对照":L"A    /    网络接口匹配");
#else
    text(dc,300,12,768,72,DIM,small,L"iPhone    /    USB  配置读取");
#endif
    const C *title,*hint,*action=0;
#ifdef PAIR46
    if(phase==PREPARE46) {
        title=prepTickPhase46==2?L"正在生成主机密钥与证书 (2/2)":L"正在生成根密钥与熵源 (1/2)";
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        hint=prepTickPhase46==2?L"约需 12 秒，生成完成后提示接手机。":L"约需 10 秒，请勿拔卡或接手机。";
#else
        hint=prepTickPhase46==2?L"约需 12 秒，生成完成后提示接手机。":L"约需 10 秒，切勿拔盘或接手机。";
#endif
    } else
#endif
    if(phase==REMOVE) {
#if defined(NEXT617) && (!defined(NEXT619) || defined(NEXT620)) && !defined(NEXT621)
        title=L"现在可拔 U 盘";
#ifdef NEXT620
        hint=L"拔盘后先别接手机。两轮都走接口 5，先 A，重开选 B。";
        const C *left=L"A   来源 2",*right=L"B   来源 4";
#elif defined(NEXT618)
        hint=L"拔盘后先别接手机。两轮都走接口 5，先 A，重开选 B。";
        const C *left=L"A   声明 3",*right=L"B   声明 5";
#else
        hint=L"拔盘后等几秒，先别接手机。第一轮选 A，重开后选 B。";
        const C *left=L"A   接口 3",*right=L"B   接口 5";
#endif
        fill(dc,40,278,388,368,AQUA);
        text(dc,40,278,388,368,BG,big,left);
        fill(dc,412,278,760,368,GOLD);
        text(dc,412,278,760,368,BG,big,right);
#else
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        title=L"保留 SD 卡，USB 口留空"; hint=L"请勿拔卡，等待提示后再接手机。";
        action=L"USB 已空，开始准备";
#else
        title=L"现在可拔 U 盘"; hint=L"先拔 U 盘，等几秒。此时请勿接手机。";
        action=L"已拔盘，启用临时匹配";
#endif
#endif
    } else if(phase==WAIT_PHONE) {
#ifdef PAIR46
        title=L"现在接入已解锁的 iPhone"; hint=L"名称/安装点取消；手机点「信任」并输入密码。";
#else
        title=L"现在接入已解锁的 iPhone"; hint=L"名称和安装提示点取消。手机选不信任。";
#endif
#ifdef SWITCH20
#ifdef WAIT23
        if(stopping23) { title=L"正在结束检测，请勿拔线"; hint=L"正在等待系统释放 USB。"; }
        else if(secondSeen23) {
            const Session20 *x=session20();
            title=x->after.step==13?L"正在接收接口 5 的数据":x->after.step==12?
                L"正在接收接口 3 的数据":L"手机已重连，正在核对参数";
#ifdef PAIR46
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
            if(x->after.step==15) title=L"正在读取公钥并生成设备证书";
            if(x->after.step==16) title=L"请在手机上点「信任」并输入密码";
            if(x->after.step==17) title=L"正在开启加密会话与 TLS 1.2 握手";
#ifdef KIT47
            if(x->after.step==18) title=L"正在加密查询或关闭会话";
            if(x->after.step==19) title=L"正在请求 CarKit 服务";
#ifdef KTLS48
            if(x->after.step==20) title=L"正在验证 CarKit 加密连接";
#ifdef ISYN49
            if(x->after.step==21) title=L"正在验证 iAP2 链路同步";
#ifdef CSM50
            if(x->after.step==22) title=L"正在等待首条 iAP2 控制消息";
#ifdef IDENT51
            if(x->after.step==23) title=L"正在核对 CEProbe 设备识别结果";
#ifdef NEXT617
            if(x->after.step==25) {
                title=x->pair.ncmStage==6?L"正在观测 USB 网络":
                      x->pair.ncmStage?L"正在准备 USB 网络":L"正在确认有线 CarPlay 状态";
            }
#endif
#endif
#endif
#endif
#endif
#else
            if(x->after.step==18) title=L"正在加密查询并清零密钥";
#endif
#elif defined(PUBLIC40)
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
            if(x->after.step==15) title=L"正在建立手机控制连接";
            if(x->after.step==16) title=L"正在检查设备公钥格式";
#elif defined(FLOW44)
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
            if(x->after.step==15) title=L"正在建立手机控制连接";
            if(x->after.step==16) title=L"正在分段查询服务类型";
#elif defined(CONTROL39)
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
            if(x->after.step==15) title=L"正在建立手机控制连接";
            if(x->after.step==16) title=L"正在确认手机服务类型";
#elif defined(COEX29)
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
#elif defined(COMBO28)
            if(x->after.step==14) title=L"正在查询 USBMUX 版本";
#elif defined(RETRY38)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(ORDER34)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(SPLIT33)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(DETAIL32)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(DIRECT31)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(ASK30)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#elif defined(ND25)
            if(x->nd.stage) title=L"正在验证手机回应，请保持连接";
#endif
#ifdef PAIR46
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
            hint=x->after.step==16?L"保持连接，请在 60 秒内于手机确认信任。":L"请保持连接，等待拔下手机的提示。";
#else
            hint=x->after.step==16?L"保持连接，请在 60 秒内于手机确认信任。":L"保持连接，等待换盘提示。无需操作。";
#endif
#else
            hint=L"保持连接，等待换盘提示。无需操作。";
#endif
        } else
#endif
        if(waiting20) { title=L"等待手机自动重连"; hint=L"保持原线连接，不需要手动拔插。"; }
        else if(snap->step) { title=L"正在检测，请保持连接"; hint=L"核对配置，仅在匹配时请求一次模式 4。"; }
#elif defined(MODE19)
        if(snap->step) { title=L"正在检测，请保持连接"; hint=L"读取 USB 配置和模式，不切换模式。"; }
#elif defined(TYPE18)
        if(snap->step) { title=L"正在检测，请保持连接"; hint=L"仅查询服务类型，不配对。"; }
#elif defined(LINK17)
        if(snap->step) { title=L"正在检测，请保持连接"; hint=L"仅测试控制连接，不配对、不读取手机内容。"; }
#elif defined(HELLO16)
        if(snap->step) { title=L"正在检测，请保持连接"; hint=L"仅查询 USBMUX 版本，不读取手机内容。"; }
#endif
#ifdef WAIT23
        U n=len;
        if(stopping23) add(L"等待安全退出");
        else {
            field(secondSeen23?L"本轮检测剩余    ":waiting20?L"等待重连剩余    ":
                  firstSeen23?L"首次检测剩余    ":L"等待接入剩余    ",remaining);
            add(L"  秒");
        }
        report[len]=0;
#else
        U n=len; field(L"等待系统回调    ",remaining); add(L"  秒"); report[len]=0;
#endif
        text(dc,40,270,760,344,AQUA,big,report+n); len=n;
#ifdef MATCH14
    } else if(phase==BETWEEN14) {
        title=L"未收到网络回调，先拔手机";
        hint=L"拔下手机等 5 秒。点下方按钮后再接手机。";
        action=L"已拔手机，开始 B 轮对照";
#endif
    } else if(phase==RETURN_DISK) {
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        title=L"拔下手机，保留 SD 卡"; hint=verdict(); action=L"保存报告到 SD 卡";
#else
        title=L"拔下手机，插回原 U 盘"; hint=verdict(); action=L"已插回 U 盘，保存报告";
#endif
    } else {
        title=L"报告已保存并核对"; hint=dest+sizeof(USB)/2-1;
        text(dc,10,265,790,338,clean?AQUA:GOLD,big,verdict());
    }
    text(dc,16,78,784,153,AQUA,big,title);
    text(dc,8,157,792,211,BRIGHT,small,hint);
    if(note) text(dc,6,211,794,263,GOLD,small,note);
    if(action) {
        fill(dc,40,278,760,368,AQUA);
        text(dc,40,278,760,368,BG,big,action);
    }
    fill(dc,40,402,760,469,PANEL);
#ifdef WAIT23
#ifdef PAIR46
    text(dc,40,402,760,469,BRIGHT,small,phase==PREPARE46?L"正在生成临时密钥，请稍候...":
         playing?(stopping23?L"正在结束，请等待":L"停止检测（正常测试无需点击）"):
#else
    text(dc,40,402,760,469,BRIGHT,small,playing?(stopping23?L"正在结束，请等待":L"停止检测（正常测试无需点击）"):
#endif
#else
    text(dc,40,402,760,469,BRIGHT,small,playing?L"结束等待并撤销临时匹配":
#endif
#ifdef MATCH14
         phase==BETWEEN14?L"跳过对照，去保存报告":
#endif
         phase==SAVED?L"退出    EXIT":L"放弃并退出");
}
#endif
static U hit(U p) {
    U px=p&65535,py=p>>16;
    if(px<40 || px>=760) return 0;
    if(py>=402 && py<469) return 9;
#if defined(NEXT617) && (!defined(NEXT619) || defined(NEXT620)) && !defined(NEXT621)
    // Dead zone keeps a drag between A and B from selecting either test.
    if(phase==REMOVE && py>=278 && py<368) return px<388?10:px>=412?11:0;
#endif
#ifdef MATCH14
    if(py>=278 && py<368 && phase==BETWEEN14) return 10+phase;
#endif
    if(py>=278 && py<368 && (phase==REMOVE || phase==RETURN_DISK)) return 10+phase;
    return 0;
}
static void video_cancel(U h) {
#ifdef SWITCH20
    if(playing) { tick20(h,1); return; }
#elif defined(HELLO16) || defined(MODE19)
    if(playing && snap->step) {
#ifdef MODE19
        snap->mode.stop=1;
#else
        snap->hello.stop = 1;
#endif
        note=L"等待 USB 操作结束，请勿拔线";
        InvalidateRect(h,0,0); return;
    }
#endif
    if(playing) { finish12(h,L"stop"); return; }
    if(phase!=SAVED && MessageBoxW(h,L"确定放弃本次检测？",CAP,0x40001)!=1) return;
    DestroyWindow(h);
}
static int video_click(U h,U key) {
#ifdef NEXT681
    /* Fail closed even if another legacy click source is added later. */
    if(playing && vid680_active()) {
        if(key==9 && ui681_link())M681(ui681_link(),Hidden)++;
        return 1;
    }
#endif
#ifdef MATCH14
    if(phase==BETWEEN14) {
        if(key==9) {
            offer14=0; release_dll();
            add(L"B skipped\r\n"); phase=RETURN_DISK; note=L"已跳过对照，插回原 U 盘后保存。";
        } else if(key==10+BETWEEN14) {
            if(GetTickCount()-waitStart14<5000) note=L"请保持接口空置，等 5 秒后再点一次";
            else if(inventory(&empty) || empty.mass) note=L"请先拔盘，保持接口空置";
            else {
                ptp14=1; offer14=0; note=0;
                start12(h);
            }
        }
        return 0;
    }
#endif
    if(key==9) { video_cancel(h); return 1; }
#if defined(NEXT617) && (!defined(NEXT619) || defined(NEXT620)) && !defined(NEXT621)
    if(phase==REMOVE && (key==10 || key==11)) {
#else
    if(phase==REMOVE && key==10) {
#endif
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
        if(inventory(&empty) || empty.mass) note=L"请移除 USB 存储设备，保留 SD 卡";
#else
        if(inventory(&empty) || empty.mass) note=L"请先拔盘，等几秒后再试";
#endif
        else {
            note=0;
            field(L"Empty active=",empty.count); add(L" mass=0\r\n");
#ifdef NEXT617
            selectedMode617=key==10?1:2;
            field(L"selectedMode=",selectedMode617); add(L"\r\n");
#endif
#ifdef PAIR46
            started=GetTickCount();
            phase=PREPARE46; prepTickPhase46=1;
            if(!SetTimer(h,2,20,0)) { finish12(h,L"timerFailed"); return 0; }
            playing=1;
#else
            start12(h);
#endif
        }
    } else if(phase==RETURN_DISK && key==10+RETURN_DISK) {
        if(!clean && owned12) restore();
        U n=len;
#ifdef NEXT681
        /* Retrying a failed save must not append duplicate cleanup rows. */
#ifdef NEXT682
        if(clean) regcode=0;
#endif
        field(L"RuleAbsent=",clean);field(L" cleanupCode=",regcode);add(L"\r\n");
#endif
        field(L"dllRemoved=",dllGone);
#ifdef NEXT683
        add(L"\r\nFull CarPlay diagnostics. Phone effect not measured.\r\n[END]\r\n");
#elif defined(NEXT681)
        add(L"\r\nSingle-touch diagnostics. Phone effect not measured.\r\n[END]\r\n");
#elif defined(NEXT621)
        add(L"\r\nIPv6 reply matching. No media session.\r\n[END]\r\n");
#elif defined(NEXT619)
        add(L"\r\nMAC comparison: fixed network interface 5. No media session.\r\n[END]\r\n");
#elif defined(NEXT618)
        add(L"\r\nUIF A/B: fixed NCM 4/5, USBHostTransport declaration only. No media session.\r\n[END]\r\n");
#elif defined(NEXT617)
        add(L"\r\nNCM A/B: wired start and bounded network diagnostics. No media session.\r\n[END]\r\n");
#elif defined(NEXT60)
        add(L"\r\nControl v1 MFi authentication then post-auth identification. No power subscriptions or CarPlay start. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(V1AUTH59)
        add(L"\r\nControl v1 MFi authentication. Respond to AA00 with AA01 and AA02 with AA03; stop after AA04/AA05. No identification or CarPlay start. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(V158)
        add(L"\r\nControl v1 offer only. Classify first message. No identification, authentication response or CarPlay start.\r\n[END]\r\n");
#elif defined(POWER57)
        add(L"\r\nAt most one identification response. No power subscription sent. Cancel once on an isolated rejection. No accessory identity, authentication response or CarPlay start.\r\n[END]\r\n");
#elif defined(CAPS56)
        add(L"\r\nOne identification response at most. Cancel once on an isolated rejection. No accessory identity, authentication response or CarPlay start.\r\n[END]\r\n");
#elif defined(MFI55)
        add(L"\r\nOne CarKit StartService request at most. Power fields 8 and 9 included. DiPlay-style local offline MFi certificate/signature exchange when identity is loaded. No CarPlay session start. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(DESC52)
        add(L"\r\nOne CarKit StartService request at most. Power fields 8 and 9 included. CEProbe receive-only capabilities. No authentication response or session start. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(IDENT51)
        add(L"\r\nOne CarKit StartService request at most. CEProbe receive-only capabilities. No authentication response or session start. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(CSM50)
        add(L"\r\nOne CarKit StartService request at most. First control receive only. No control messages sent. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(ISYN49)
        add(L"\r\nOne CarKit StartService request at most. iAP2 link synchronization only. No identification or control messages. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(KTLS48)
        add(L"\r\nOne CarKit StartService request at most. TLS handshake only. No service application writes. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(KIT47)
        add(L"\r\nOne CarKit StartService request at most. No service connection. Post-session NCM receive only.\r\n[END]\r\n");
#elif defined(PAIR46)
        add(L"\r\nUser-consented standard Lockdown Pair, StartSession, BearSSL TLS 1.2 mutual auth, encrypted QueryType, StopSession, and RAM wipe. No persistent keys or device IDs saved.\r\n[END]\r\n");
#elif defined(RETRY38)
        add(L"\r\nNo forced USB reset, pairing or saved addresses. USB network TX limited to at most three neighbor solicitations and two local mDNS queries.\r\n[END]\r\n");
#elif defined(SPLIT33)
        add(L"\r\nNo forced USB reset, pairing or saved addresses. USB network TX limited to two neighbor solicitations and two local mDNS queries.\r\n[END]\r\n");
#elif defined(ASK30)
        add(L"\r\nNo forced USB reset, pairing or saved addresses. At most two neighbor solicitations and one local mDNS query.\r\n[END]\r\n");
#elif defined(ND25)
        add(L"\r\nNo forced USB reset, pairing or saved addresses. USB network TX limited to two neighbor solicitations.\r\n[END]\r\n");
#elif defined(RX22)
#ifdef NET634
        add(L"\r\nIPv6 TCP 7000 counters only. No pairing or media.\r\n[END]\r\n");
#else
        add(L"\r\nNo forced USB reset, pairing, network TX or saved frame content.\r\n[END]\r\n");
#endif
#elif defined(NTB21)
        add(L"\r\nNo forced USB reset, pairing, SET_INTERFACE or network packets.\r\n[END]\r\n");
#elif defined(SWITCH20)
        add(L"\r\nNo forced USB reset, pairing or phone service requests.\r\n[END]\r\n");
#elif defined(MODE19)
        add(L"\r\nNo USB mode switch, reset, pairing or phone service requests.\r\n[END]\r\n");
#elif defined(TYPE18)
        add(L"\r\nQueryType only. No pairing, mode switch or device reset.\r\n[END]\r\n");
#elif defined(LINK17)
        add(L"\r\nNo application requests, pairing, mode switch or device reset.\r\n[END]\r\n");
#elif defined(HELLO16)
        add(L"\r\nNo pairing, SETUP, mode switch or device reset.\r\n[END]\r\n");
#else
        add(L"\r\nNo control claimed. No USB transfers requested.\r\n[END]\r\n");
#endif
        save_usb(); len=n;
#ifdef TYPE18
#ifdef NEXT617
        if(phase==SAVED && clean) note=gate->skipped?L"部分旧助手未确认，请拍照并退出。":
            (snap && (snap->mode.cleanup || session20()->after.mode.cleanup))?L"USB 清理异常，请拍照并停止测试。":
#ifdef NEXT618
            (snap && session20()->pair.ncmRestore==2)?L"接口 5 复原异常，请拍照并停止测试。":
#ifdef NEXT621
#if defined(SD639) || defined(SD640) || defined(SD641) || defined(SD642) || defined(SD643) || defined(SD644) || defined(SD645) || defined(SD646) || defined(SD647) || defined(SD648) || defined(SD649) || defined(SD650) || defined(SD651) || defined(SD652)
            L"本轮已保存，退出并关机后再取 SD 卡。";
#else
            L"本轮已保存，退出后请带回 U 盘。";
#endif
#elif defined(NEXT620)
            selectedMode617==1?L"退出后重开 IPNCM20，拔盘后选 B 来源 4。":L"报告已保存，退出后请带回 U 盘。";
#elif defined(NEXT619)
            L"单轮核对已保存，退出后请带回 U 盘。";
#else
            selectedMode617==1?L"退出后重开 IPNCM18，拔盘后选 B 声明 5。":L"本轮已保存。两轮都完成后请带回 U 盘。";
#endif
#else
            selectedMode617==1?L"退出后重开 IPNCM17，拔盘后选 B。":L"本轮已保存。两轮都完成后请带回 U 盘。";
#endif
#else
        if(phase==SAVED && clean) note=gate->skipped?L"部分旧助手未确认，请拍照并退出。":L"可直接退出。本版助手保留供复用。";
#endif
#endif
        if(phase==SAVED && !clean) note=L"拔掉手机后重进导航，选择清理。";
    }
    return 0;
}
#ifdef PAIR46
static void prep_tick46(U h) {
    if(prepTickPhase46==1) {
        if(!prep46_step1()) {
            KillTimer(h,2); playing=0; prepFail46=1;
            prep46_wipe_all();
            finish12(h,L"keygenFailed");
            return;
        }
        prepTickPhase46=2;
        InvalidateRect(h,0,0);
        return;
    }
    if(prepTickPhase46==2) {
        KillTimer(h,2); playing=0;
        if(!prep46_step2()) {
            prepFail46=1;
            prep46_wipe_all();
            finish12(h,L"keygenFailed");
            return;
        }
#ifdef NEXT684
        pair684_snapshot_from_prep();
#endif
        start12(h);
        InvalidateRect(h,0,0);
    }
}
#endif
static void video_tick(U h) {
    if(!playing) return;
#ifdef PAIR46
    if(phase==PREPARE46) { prep_tick46(h); return; }
#endif
#ifdef SWITCH20
    tick20(h,0);
#else
    U elapsed=GetTickCount()-started;
    if(snap->gate==DONE12) finish12(h,L"callback");
#if defined(HELLO16) || defined(MODE19)
    else if(snap->step && elapsed>=WAIT_SECONDS*1000) {
#ifdef MODE19
        snap->mode.stop=1;
#else
        snap->hello.stop = 1;
#endif
        note=L"等待系统释放 USB，请勿换盘。若卡住请拍照。";
        InvalidateRect(h,0,0);
    }
#endif
    else if(elapsed>=WAIT_SECONDS*1000) {
#ifdef MATCH14
        offer14=!ptp14 && armed;
#endif
        finish12(h,L"timeout");
    }
    else {
        U left=WAIT_SECONDS;
        while(elapsed>=1000) { elapsed-=1000; left--; }
        if(left!=remaining) { remaining=left; InvalidateRect(h,0,0); }
    }
#endif
}

