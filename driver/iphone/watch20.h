// 2.0 UI logic. Wait for one further CE callback, never force a USB reset.
static U wait20,waiting20;
static Session20 *session20(void) { return (Session20*)snap; }
static void finish12(U,const C*);
#ifdef NTB21
#include "watch21.h"
#endif
#ifdef WAIT23
#include "watch23.h"
#endif
#ifdef NEXT666
#include "trace666_report.h"
#endif
#ifdef NEXT668
#include "trace668_report.h"
#endif
#ifdef NEXT681
#include "trace681_report.h"
#endif
static void report20(void) {
    const Session20 *x=session20();
    const Snapshot *p=&x->after;
#ifdef NTB21
    report21(x);
#ifdef COEX29
    field(L"preChecked=",x->preChecked); field(L" postChecked=",x->postChecked);
    field(L" postBlocks=",x->postBlocks); field(L" muxMs=",x->muxMs); add(L"\r\n");
#endif
#ifdef CONTROL39
#ifdef PAIR46
#ifdef KIT47
    field(L"kitSent=",x->kitSent); field(L" kitResult=",x->kitResult);
    field(L" kitSSL=",x->kitSSL); field(L" kitBytes=",x->kitBytes);
    field(L" kitMs=",x->kitMs); add(L"\r\n");
#ifdef KTLS48
    field(L"svcResult=",x->svcResult); field(L" connected=",x->svcConnected);
    field(L" version=",x->svcVersion); field(L" suite=",x->svcSuite);
    field(L" peer=",x->svcPeer); field(L" tlsClosed=",x->svcTlsClosed);
    field(L" closed=",x->svcClosed); field(L" error=",x->svcError);
    field(L" io=",x->svcIO); field(L" elapsedMs=",x->svcMs);
    field(L" deferred=",x->svcDeferred); add(L"\r\n");
#ifdef ISYN49
    field(L"synResult=",x->synResult); field(L" sent=",x->synSent);
    field(L" marker=",x->synMarker); field(L" bytes=",x->synBytes);
    field(L" valid=",x->synValid); field(L" ack=",x->synAck);
    field(L" window=",x->synWindow); field(L" limit=",x->synLimit);
    field(L" sessions=",x->synSessions); field(L" controlVer=",x->synControl);
#if defined(V1AUTH59)
    field(L" offered=",1);
#elif defined(V158)
    field(L" offered=",CONTROL_VERSION58);
#endif
    field(L" io=",x->synIO); field(L" elapsedMs=",x->synMs); add(L"\r\n");
#ifdef CSM50
    field(L"cmResult=",x->cmResult); field(L" kind=",x->cmKind);
#ifdef V158
    field(L" request=",x->cmRequest);
#endif
    field(L" length=",x->cmLen); field(L" bytes=",x->cmBytes);
    field(L" frames=",x->cmFrames); field(L" ackOnly=",x->cmAckOnly);
    field(L" repeat=",x->cmRepeat); field(L" io=",x->cmIO);
    field(L" elapsedMs=",x->cmMs); add(L"\r\n");
#ifdef IDENT51
    field(L"idResult=",x->idResult); field(L" sent=",x->idSent);
    field(L" tx=",x->idTx); field(L" rx=",x->idRx); field(L" length=",x->idLen);
    field(L" frames=",x->idFrames); field(L" ackOnly=",x->idAcks);
    field(L" mask=",x->idMask); field(L" other=",x->idOther);
    field(L" follow=",x->idFollow); field(L" rejectedCaps=",x->idRejectCaps);
#ifdef CAPS56
    field(L" cancel=",x->idCancel); field(L" cancelIO=",x->idCancelIO);
    field(L" rejectedSent=",x->idSentReject);
#ifdef POWER57
    field(L" powerCheck=",x->idPowerCheck);
#endif
#endif
    field(L" io=",x->idIO); field(L" elapsedMs=",x->idMs); add(L"\r\n");
#ifdef MFI55
    field(L"authResult=",x->pair.authResult); field(L" cert=",x->pair.authCert);
    field(L" challenge=",x->pair.authChallenge); field(L" signature=",x->pair.authSignature);
    field(L" turns=",x->pair.authTurns); field(L" authIo=",x->pair.authIo);
    field(L" authErr=",x->pair.authErr); field(L" authMs=",x->pair.authMs); add(L"\r\n");
#ifdef NEXT60
    field(L"postResult=",x->pair.postResult); field(L" postStart=",x->pair.postStart);
    field(L" postKind=",x->pair.postKind); field(L" postLen=",x->pair.postLen);
    field(L" postIdResult=",x->pair.postIdResult); field(L" postIdKind=",x->pair.postIdKind);
    field(L" postIdLen=",x->pair.postIdLen); field(L" postAfterKind=",x->pair.postAfterKind);
    field(L" postAfterLen=",x->pair.postAfterLen); field(L" postMs=",x->pair.postMs);
    field(L" postIO=",x->pair.postIO);
#ifdef NEXT61
    field(L" postRejectMask=",x->pair.postRejectMask);
    field(L" postRejectOther=",x->pair.postRejectOther);
#endif
    add(L"\r\n");
#ifdef NEXT62
    field(L"powerResult=",x->pair.powerResult); field(L" subSent=",x->pair.subSent);
    field(L" subIO=",x->pair.subIO); field(L" availWired=",x->pair.availWired);
    field(L" availIdLen=",x->pair.availIdLen); add(L"\r\n");
#endif
#ifdef NEXT63
    field(L"postSeqCount=",x->pair.postSeqCount);
    field(L" postLastKind=",x->pair.postLastKind);
    field(L" postLastLen=",x->pair.postLastLen); add(L"\r\n");
#if defined(NEXT625) || defined(NEXT626)
    for(U i=0;i<x->pair.postSeqCount && i<16;i++) {
#else
    for(U i=0;i<x->pair.postSeqCount && i<8;i++) {
#endif
        field(L"postMsg",i); field(L" kind=",x->pair.postSeqKind[i]);
        field(L" len=",x->pair.postSeqLen[i]); add(L"\r\n");
    }
#endif
#ifdef NEXT64
    field(L"startResult=",x->pair.startResult); field(L" startLen=",x->pair.startLen);
    field(L" startMs=",x->pair.startMs); field(L" startIO=",x->pair.startIO);
    field(L" startSeqCount=",x->pair.startSeqCount); add(L"\r\n");
    for(U i=0;i<x->pair.startSeqCount && i<4;i++) {
        field(L"startMsg",i); field(L" kind=",x->pair.startSeqKind[i]);
        field(L" len=",x->pair.startSeqLen[i]); add(L"\r\n");
    }
#endif
#ifdef NEXT65
    field(L"ncmOpen=",x->pair.ncmOpen); field(L" ncmBlocks=",x->pair.ncmBlocks);
    field(L" ncmFrames=",x->pair.ncmFrames); field(L" ncmNs=",x->pair.ncmNs);
    field(L" ncmNa=",x->pair.ncmNa); field(L" ncmSyn=",x->pair.ncmSyn);
    field(L" ncmMs=",x->pair.ncmMs); field(L" ncmErr=",x->pair.ncmErr); add(L"\r\n");
#endif
#ifdef NEXT66
    field(L"ncmMdns=",x->pair.ncmMdns); field(L" ncmMdnsQuery=",x->pair.ncmMdnsQuery);
    field(L" ncmMdnsReply=",x->pair.ncmMdnsReply); field(L" ncmUdpOther=",x->pair.ncmUdpOther);
    field(L" ncmTcpOther=",x->pair.ncmTcpOther); field(L" ncmIcmpOther=",x->pair.ncmIcmpOther);
    add(L"\r\n");
#endif
#ifdef NEXT67
    field(L"ncmMdnsAirplay=",x->pair.ncmMdnsAirplay); field(L" ncmMdnsRaop=",x->pair.ncmMdnsRaop);
    field(L" ncmMdnsOtherName=",x->pair.ncmMdnsOtherName); field(L" ncmMdnsPtrQ=",x->pair.ncmMdnsPtrQ);
    field(L" ncmMdnsSrvQ=",x->pair.ncmMdnsSrvQ); field(L" ncmMdnsTxtQ=",x->pair.ncmMdnsTxtQ);
    field(L" ncmMdnsAaaaQ=",x->pair.ncmMdnsAaaaQ); field(L" ncmMdnsOtherQ=",x->pair.ncmMdnsOtherQ);
    add(L"\r\n");
#endif
#ifdef NEXT68
    field(L"ncmMdnsServices=",x->pair.ncmMdnsServices);
    field(L" ncmMdnsCarplayCtrl=",x->pair.ncmMdnsCarplayCtrl);
    field(L" ncmMdnsCompanion=",x->pair.ncmMdnsCompanion);
    field(L" ncmMdnsNameLen=",x->pair.ncmMdnsNameLen);
    field(L" ncmMdnsNameHash=",x->pair.ncmMdnsNameHash); add(L"\r\n");
#endif
#ifdef NEXT69
    field(L"ncmMdnsAnnounce=",x->pair.ncmMdnsAnnounce); add(L"\r\n");
#endif
#ifdef NEXT610
    field(L"ncmPeer=",x->pair.ncmPeer); field(L" ncmProbeSent=",x->pair.ncmProbeSent);
    field(L" ncmPeerNa=",x->pair.ncmPeerNa); field(L" ncmEchoReply=",x->pair.ncmEchoReply);
    add(L"\r\n");
#endif
#ifdef NEXT612
    field(L"ncmStartRetry=",x->pair.ncmStartRetry); add(L"\r\n");
#endif
#ifdef NEXT614
    field(L"ncmTcpSynAck=",x->pair.ncmTcpSynAck);
    field(L" ncmTcpEstablished=",x->pair.ncmTcpEstablished);
    field(L" ncmRtspInfo=",x->pair.ncmRtspInfo);
    field(L" ncmTcpData=",x->pair.ncmTcpData); add(L"\r\n");
#endif
#ifdef NEXT616
    field(L"ncmNextMethod=",x->pair.ncmNextMethod);
    field(L" ncmNextPath=",x->pair.ncmNextPath);
    field(L" ncmNextLen=",x->pair.ncmNextLen); add(L"\r\n");
#endif
#ifdef NEXT637
    field(L"lwMac=",x->pair.lwMacState); field(L" lwSyn7000=",x->pair.lwSyn7000);
    field(L" lwStage=",x->pair.lwStage);
    field(L" lwAccepted=",x->pair.lwAccepted); field(L" lwBytes=",x->pair.lwBytes);
    field(L" lwClosed=",x->pair.lwClosed); field(L" lwErrors=",x->pair.lwErrors);
    field(L" lwRxBlocks=",x->pair.lwRxBlocks); field(L" lwStartRetry=",x->pair.lwStartRetry);
    field(L" lwErr=",x->pair.lwErr); field(L" lwMs=",x->pair.lwMs); add(L"\r\n");
    field(L"lwRxPad=",x->pair.lwRxPad); field(L" lwRxMulti=",x->pair.lwRxMulti);
    field(L" lwMaxFrame=",x->pair.lwMaxFrame); field(L" lwTail=",x->pair.lwTail);
    field(L" lwTailNZ=",x->pair.lwTailNZ); field(L" lwFeedErr=",x->pair.lwFeedErr);
    field(L" lwTx=",x->pair.lwTx); add(L"\r\n");
    field(L"lwTailSamples=",x->pair.lwTailSamples); field(L" lwTailZero=",x->pair.lwTailZero);
    field(L" lwTailPrint=",x->pair.lwTailPrint); field(L" lwTailNonAscii=",x->pair.lwTailNonAscii);
    field(L" lwTailRunZero=",x->pair.lwTailRunZero); add(L"\r\n");
    field(L"lwFrIPv6=",x->pair.lwFrIPv6); field(L" lwFrUDP=",x->pair.lwFrUDP);
    field(L" lwFrTCP=",x->pair.lwFrTCP); field(L" lwFrICMP6=",x->pair.lwFrICMP6);
    field(L" lwFrOther=",x->pair.lwFrOther); field(L" lwFrNonIP=",x->pair.lwFrNonIP); add(L"\r\n");
    field(L"lwFrMDNS=",x->pair.lwFrMDNS); field(L" lwFrMLD=",x->pair.lwFrMLD);
    field(L" lwFrNS=",x->pair.lwFrNS); field(L" lwFrNA=",x->pair.lwFrNA);
    field(L" lwFrRA=",x->pair.lwFrRA); field(L" lwFrRS=",x->pair.lwFrRS); add(L"\r\n");
    field(L"lwMdQuery=",x->pair.lwMdQuery); field(L" lwMdReply=",x->pair.lwMdReply);
    field(L" lwMdQAirplay=",x->pair.lwMdQAirplay); field(L" lwMdQRaop=",x->pair.lwMdQRaop);
    field(L" lwMdQSvc=",x->pair.lwMdQSvc); field(L" lwMdQOther=",x->pair.lwMdQOther);
    field(L" lwMdOther=",x->pair.lwMdOther); add(L"\r\n");
    field(L"lwMdOLabLen=",x->pair.lwMdOLabLen); field(L" lwMdOLabCnt=",x->pair.lwMdOLabCnt);
    field(L" lwMdOUnderscore=",x->pair.lwMdOUnderscore); field(L" lwMdOAlpha=",x->pair.lwMdOAlpha);
    field(L" lwMdOOtherChar=",x->pair.lwMdOOtherChar); add(L"\r\n");
    field(L"lwFrOtherNHHop=",x->pair.lwFrOtherNHHop); field(L" lwFrOtherNHOpt=",x->pair.lwFrOtherNHOpt);
    field(L" lwFrOtherNHFrag=",x->pair.lwFrOtherNHFrag); field(L" lwFrOtherNHOther=",x->pair.lwFrOtherNHOther);
    field(L" lwFrOtherNHLast=",x->pair.lwFrOtherNHLast); add(L"\r\n");
    field(L"lwFrExtWalked=",x->pair.lwFrExtWalked); field(L" lwFrExtUDP=",x->pair.lwFrExtUDP);
    field(L" lwFrExtTCP=",x->pair.lwFrExtTCP); field(L" lwFrExtICMP6=",x->pair.lwFrExtICMP6);
    field(L" lwFrExtOther=",x->pair.lwFrExtOther); field(L" lwFrExtBad=",x->pair.lwFrExtBad); add(L"\r\n");
    field(L"lwMdQCompanion=",x->pair.lwMdQCompanion); field(L" lwMdQCtrl=",x->pair.lwMdQCtrl);
    field(L" lwMdQCarplay=",x->pair.lwMdQCarplay); field(L" lwMdQRemoted=",x->pair.lwMdQRemoted);
    field(L" lwMdQMobdev=",x->pair.lwMdQMobdev); add(L"\r\n");
    field(L"lwClQuery=",x->pair.lwClQuery); field(L" lwClReply=",x->pair.lwClReply); add(L"\r\n");
    field(L"lwQueued=",x->pair.lwQueued); field(L" lwSubmitted=",x->pair.lwSubmitted);
    field(L" lwFull=",x->pair.lwFull); field(L" lwShortWrite=",x->pair.lwShortWrite);
    field(L" lwWriteError=",x->pair.lwWriteError); field(L" lwCancelled=",x->pair.lwCancelled); add(L"\r\n");
    field(L"lwNonFirst=",x->pair.lwNonFirst); field(L" lwFragHead=",x->pair.lwFragHead);
    field(L" lwUnclassified=",x->pair.lwUnclassified); field(L" lwOtherAddr=",x->pair.lwOtherAddr);
    field(L" lwOtherPort=",x->pair.lwOtherPort); add(L"\r\n");
    field(L"lwSaFull=",x->pair.lwSaFull); field(L" lwNsFull=",x->pair.lwNsFull);
    field(L" lwNaFull=",x->pair.lwNaFull); add(L"\r\n");
    field(L"lwPhoneSeen=",x->pair.lwPhoneSeen); field(L" lwNsSent=",x->pair.lwNsSent);
    field(L" lwNaMatch=",x->pair.lwNaMatch); add(L"\r\n");
#endif
#ifdef NEXT640
    { const Timing640Stat *tm=&x->timing640;
      field(L"lwTFlags=",tm->flags); field(L" lwTReady=",tm->ready);
      field(L" lwTBootMs=",tm->bootMs); field(L" lwTReadyMs=",tm->readyMs);
      field(L" lwTStartAtMs=",tm->startAtMs); field(L" lwTStartDoneMs=",tm->startDoneMs);
      field(L" lwTPumpMs=",tm->pumpMs); field(L" lwTInMs=",tm->inMs); add(L"\r\n");
      field(L"lwTRxMs=",tm->rxMs); field(L" lwTOutFullMs=",tm->outFullMs);
      field(L" lwTNsMs=",tm->nsMs); field(L" lwTFrNsMs=",tm->frNsMs);
      field(L" lwTNaSeenMs=",tm->naSeenMs); field(L" lwTNaMatchMs=",tm->naMatchMs);
      field(L" lwTSynMs=",tm->synMs); add(L"\r\n");
      field(L"lwTSaMs=",tm->saMs); field(L" lwTAcceptedMs=",tm->acceptedMs);
      field(L" lwTDataMs=",tm->dataMs); field(L" lwTClosedMs=",tm->closedMs);
      field(L" lwTPreFirstMs=",tm->preFirstMs); field(L" lwTPreIdMs=",tm->preIdMs);
      field(L" lwTMaxGap=",tm->maxGap); field(L" lwTPumpCalls=",tm->pumpCalls);
      field(L" lwTInSubmits=",tm->inSubmits); add(L"\r\n");
      field(L"lwTPoll=",tm->poll); field(L" lwTPollMsg=",tm->pollMsg);
      field(L" lwTPollTimeout=",tm->pollTimeout); field(L" lwTPollError=",tm->pollError);
      field(L" lwTPollStored=",tm->pollStored); field(L" lwTPollMore=",tm->pollMore);
      add(L"\r\n");
      for(U ti=0;ti<16;ti++) {
          if(ti==0) field(L"lwTPre0Ms=",tm->preSeqMs[0]);
          else { field(L" lwTPre",ti); field(L"Ms=",tm->preSeqMs[ti]); }
      }
      add(L"\r\n");
      for(U ti=0;ti<4;ti++) {
          field(ti?L" lwTCtl":L"lwTCtl",ti);
          field(L"Ms=",tm->ctlMs[ti]); field(L" lwTCtl",ti);
          field(L"Kind=",tm->ctlKind[ti]); field(L" lwTCtl",ti);
          field(L"Len=",tm->ctlLen[ti]);
      }
      add(L"\r\n");
#ifdef NEXT666
#ifdef NEXT681
      if(useCompact681)compact666_681(&tm->trace666);else
#endif
      report666(&tm->trace666);
#endif
#ifdef NEXT668
#ifdef NEXT681
      if(useCompact681)compact668_681(&tm->trace668);else
#endif
      report668(&tm->trace668);
#endif
      field(L"lwTNDState=",tm->ndState); field(L" lwTNDSeen=",tm->ndSeen);
      field(L" lwTNDChanges=",tm->ndChanges); field(L" lwTNDQueued=",tm->ndQueued);
      field(L" lwTDstAny=",tm->dstAny); field(L" lwTDstTCP=",tm->dstTCP);
      field(L" lwTDst7000=",tm->dst7000); field(L" lwTDstUDP=",tm->dstUDP);
      field(L" lwTDstICMP6=",tm->dstICMP6); add(L"\r\n");
#ifdef NEXT645
      field(L"lwS645Armed=",tm->schedArmedAtStart);
      field(L" lwS645Svc=",tm->schedServiced);
      field(L" lwS645InMs=",tm->schedInArmedMs);
      field(L" lwS645MaxNoIn=",tm->schedMaxNoInMs);
      field(L" lwS645OutTo=",tm->schedOutToCancel);
      field(L" lwS645OutStop=",tm->schedOutStopCancel);
      field(L" lwS645InTo=",tm->schedInToCancel);
      field(L" lwS645InStop=",tm->schedInStopCancel);
      field(L" lwS645OutMaxMs=",tm->schedMaxOutWaitMs);
      field(L" lwS645PollMs=",tm->schedPollMs);
      field(L" lwS645MaxPoll=",tm->schedMaxPollMs);
      add(L"\r\n");
#endif
#ifdef NEXT646
      field(L"lwN646InTry=",tm->ncm646SetInputTry);
      field(L" lwN646InOk=",tm->ncm646SetInputOk);
      field(L" lwN646InErr=",tm->ncm646SetInputErr);
      field(L" lwN646FltTry=",tm->ncm646SetFilterTry);
      field(L" lwN646FltOk=",tm->ncm646SetFilterOk);
      field(L" lwN646FltErr=",tm->ncm646SetFilterErr);
      field(L" lwN646IntOpen=",tm->ncm646IntOpen);
      field(L" lwN646IntSub=",tm->ncm646IntSubmits);
      field(L" lwN646IntEvt=",tm->ncm646IntEvents);
      field(L" lwN646LinkUp=",tm->ncm646LinkUp);
      field(L" lwN646LinkMs=",tm->ncm646LinkUpMs);
      field(L" lwN646Speed=",tm->ncm646SpeedEvents);
      field(L" lwN646Restate=",tm->ncm646Restate);
      add(L"\r\n");
#endif
#ifdef NEXT647
      field(L"lwN647FirstEth=",tm->n647FirstEth);
      field(L" lwN647Arp=",tm->n647Arp);
      field(L" lwN647Ipv4=",tm->n647Ipv4);
      field(L" lwN647OtherEth=",tm->n647OtherEth);
      field(L" lwN647V4Udp=",tm->n647V4Udp);
      field(L" lwN647V4Tcp=",tm->n647V4Tcp);
      field(L" lwN647V4Syn=",tm->n647V4Syn);
      field(L" lwN647V4Syn7000=",tm->n647V4Syn7000);
      field(L" lwN647V4Icmp=",tm->n647V4Icmp);
      field(L" lwN647V4Dhcp=",tm->n647V4Dhcp);
      field(L" lwN647V4Mdns=",tm->n647V4Mdns);
      add(L"\r\n");
#endif
#ifdef NEXT648
      field(L"lwN648LastRxMs=",tm->n648LastRxMs);
      field(L" lwN648PostAccBlocks=",tm->n648PostAccBlocks);
      field(L" lwN648PostAccV6=",tm->n648PostAccV6);
      field(L" lwN648PostAccNonIP=",tm->n648PostAccNonIP);
      field(L" lwN648PostAccTx=",tm->n648PostAccTx);
      field(L" lwN648TcpFlags=",tm->n648TcpFlags);
      field(L" lwN648TcpMaxPay=",tm->n648TcpMaxPay);
      field(L" lwN648FragProto=",tm->n648FragProto);
      field(L" lwN648TcpState=",tm->n648TcpState);
      field(L" lwN648FirstMethod=",tm->n648FirstMethod);
      field(L" lwN648FirstPath=",tm->n648FirstPath);
      add(L"\r\n");
#endif
#ifdef NEXT649
      field(L"lwN649ReqCount=",tm->n649ReqCount);
      field(L" lwN649M1Flags=",tm->n649M1Flags);
      field(L" lwN649M1Len=",tm->n649M1Len);
      field(L" lwN649M2Sent=",tm->n649M2Sent);
      field(L" lwN649M3Seen=",tm->n649M3Seen);
      field(L" lwN649M3Ok=",tm->n649M3Ok);
      field(L" lwN649M4Sent=",tm->n649M4Sent);
      field(L" lwN649M5Seen=",tm->n649M5Seen);
      field(L" lwN649M5DecOk=",tm->n649M5DecOk);
      field(L" lwN649M6Sent=",tm->n649M6Sent);
      field(L" lwN649PvSeen=",tm->n649PvSeen);
      field(L" lwN649PvM1Len=",tm->n649PvM1Len);
      field(L" lwN649LastErr=",tm->n649LastErr);
      field(L" lwN649StageMs=",tm->n649StageMs);
      add(L"\r\n");
#ifdef NEXT651
      field(L"lwN651M1Method=",tm->n651M1Method);
      field(L" lwN651M4MfiSent=",tm->n651M4MfiSent);
      field(L" lwN651M4Len=",tm->n651M4Len);
      field(L" lwN651M4MfiErr=",tm->n651M4MfiErr);
      field(L" lwN651PostM4Bytes=",tm->n651PostM4Bytes);
      field(L" lwN651PostM4First=",tm->n651PostM4First);
      add(L"\r\n");
#endif
#endif
#ifdef NEXT652
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE652(value) L##value
#define FIELD652(name) field(L"lwN652" WIDE652(#name) L"=",tm->first652[D652_##name]); put(' ');
      FIRST652_ROW0(FIELD652)
      add(L"\r\n");
      FIRST652_ROW1(FIELD652)
      add(L"\r\n");
      FIRST652_ROW2(FIELD652)
      add(L"\r\n");
#undef FIELD652
#undef WIDE652
#endif
#ifdef NEXT653
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE653(value) L##value
#define FIELD653(name) field(L"lwN653" WIDE653(#name) L"=",tm->delivery653[D653_##name]); put(' ');
      DELIVERY653_ROW0(FIELD653)
      add(L"\r\n");
      DELIVERY653_ROW1(FIELD653)
      add(L"\r\n");
      DELIVERY653_ROW2(FIELD653)
      add(L"\r\n");
#undef FIELD653
#undef WIDE653
#endif
#ifdef NEXT654
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE654(value) L##value
#define FIELD654(name) field(L"lwN654" WIDE654(#name) L"=",tm->events654[D654_##name]); put(' ');
      EVENTS654_ROW0(FIELD654)
      add(L"\r\n");
      EVENTS654_ROW1(FIELD654)
      add(L"\r\n");
      EVENTS654_ROW2(FIELD654)
      add(L"\r\n");
#undef FIELD654
#undef WIDE654
#endif
#ifdef NEXT655
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE655(value) L##value
#define FIELD655(name) field(L"lwN655" WIDE655(#name) L"=",tm->verify655[V655_##name]); put(' ');
      VERIFY655_ROW0(FIELD655)
      add(L"\r\n");
      VERIFY655_ROW1(FIELD655)
      add(L"\r\n");
      VERIFY655_ROW2(FIELD655)
      add(L"\r\n");
#undef FIELD655
#undef WIDE655
#endif
#ifdef NEXT656
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE656(value) L##value
#define FIELD656(name) field(L"lwN656" WIDE656(#name) L"=",tm->postm4_656[P656_##name]); put(' ');
      POSTM4_656_ROW0(FIELD656)
      add(L"\r\n");
      POSTM4_656_ROW1(FIELD656)
      add(L"\r\n");
#undef FIELD656
#undef WIDE656
#endif
#ifdef NEXT657
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE657(value) L##value
#define FIELD657(name) field(L"lwN657" WIDE657(#name) L"=",tm->postm4_657[P657_##name]); put(' ');
      POSTM4_657_ROW0(FIELD657)
      add(L"\r\n");
      POSTM4_657_ROW1(FIELD657)
      add(L"\r\n");
#undef FIELD657
#undef WIDE657
#endif
#ifdef NEXT658
      /* Same order as the shared numeric array. No endpoints or data. */
#define WIDE658(value) L##value
#define FIELD658(name) field(L"lwN658" WIDE658(#name) L"=",tm->postm4_658[P658_##name]); put(' ');
      POSTM4_658_ROW0(FIELD658)
      add(L"\r\n");
#undef FIELD658
#undef WIDE658
#endif
#ifdef NEXT660
#define WIDE660(value) L##value
#define FIELD660(name) field(L"lwN660" WIDE660(#name) L"=",tm->link660[L660_##name]); put(' ');
      LINK660_ROW0(FIELD660)
      add(L"\r\n");
      LINK660_ROW1(FIELD660)
      add(L"\r\n");
      LINK660_ROW2(FIELD660)
      add(L"\r\n");
#undef FIELD660
#undef WIDE660
#endif
#ifdef NEXT661
#define WIDE661(value) L##value
#define FIELD661(name) field(L"lw61" WIDE661(#name) L"=",tm->link661[L661_##name]); put(' ');
      LINK661_ROW0(FIELD661)
      add(L"\r\n");
      LINK661_ROW1(FIELD661)
      add(L"\r\n");
#undef FIELD661
#undef WIDE661
#endif
#ifdef NEXT662
#define WIDE662(value) L##value
#define FIELD662(name) field(L"lw62" WIDE662(#name) L"=",tm->link662[L662_##name]); put(' ');
      LINK662_ROW0(FIELD662)
      add(L"\r\n");
      LINK662_ROW1(FIELD662)
      add(L"\r\n");
#undef FIELD662
#undef WIDE662
#endif
#ifdef NEXT663
#define WIDE663(value) L##value
#define FIELD663(name) field(L"lw63" WIDE663(#name) L"=",tm->link663[L663_##name]); put(' ');
      LINK663_ROW0(FIELD663)
      add(L"\r\n");
      LINK663_ROW1(FIELD663)
      add(L"\r\n");
#undef FIELD663
#undef WIDE663
#endif
#ifdef NEXT667
#define WIDE667(value) L##value
#define FIELD667(name) field(L"lwN667" WIDE667(#name) L"=",tm->postm4_667[P667_##name]); put(' ');
      POSTM4_667_ROW0(FIELD667)
      add(L"\r\n");
      POSTM4_667_ROW1(FIELD667)
      add(L"\r\n");
      POSTM4_667_ROW2(FIELD667)
      add(L"\r\n");
      POSTM4_667_ROW3(FIELD667)
      add(L"\r\n");
#undef FIELD667
#undef WIDE667
#endif
#ifdef NEXT670
#define WIDE670(value) L##value
#define FIELD670(name) field(L"lwN670" WIDE670(#name) L"=",tm->postm4_670[P670_##name]); put(' ');
      POSTM4_670_ROW0(FIELD670)
      add(L"\r\n");
      POSTM4_670_ROW1(FIELD670)
      add(L"\r\n");
#undef FIELD670
#undef WIDE670
#endif
#ifdef NEXT674
#define WIDE674(value) L##value
#define FIELD674(name) field(L"lwS674" WIDE674(#name) L"=",tm->screen674[S674_##name]); put(' ');
      SCREEN674_ROW0(FIELD674)
      add(L"\r\n");
      SCREEN674_ROW1(FIELD674)
      add(L"\r\n");
      SCREEN674_ROW2(FIELD674)
      add(L"\r\n");
      SCREEN674_ROW3(FIELD674)
      add(L"\r\n");
#undef FIELD674
#undef WIDE674
#endif
#ifdef NEXT675
#define WIDE675(value) L##value
#define FIELD675(name) field(L"lwT675" WIDE675(#name) L"=",tm->timeline675[T675_##name]); put(' ');
      TIMELINE675_ROW0(FIELD675)
      add(L"\r\n");
      TIMELINE675_ROW1(FIELD675)
      add(L"\r\n");
      TIMELINE675_ROW2(FIELD675)
      add(L"\r\n");
#undef FIELD675
#undef WIDE675
#endif
#ifdef NEXT676
#define WIDE676(value) L##value
#define PRINT676(name, idx) field(L"lwD676" WIDE676(#name) L"=",tm->screen676[idx]); put(' '); if((idx)==9) add(L"\r\n");
      FIELD676(PRINT676)
      add(L"\r\n");
#undef PRINT676
#undef WIDE676
#endif
#ifdef NEXT678
#define WIDE678(value) L##value
#define PRINT678(name, idx) field(L"lwC678" WIDE678(#name) L"=",tm->cmd678[idx]); put(' ');
      FIELD678(PRINT678)
      add(L"\r\n");
#undef PRINT678
#undef WIDE678
#endif
#ifdef NEXT680
#define WIDE680(value) L##value
#define PRINT680(name, idx) field(L"lwN680" WIDE680(#name) L"=",tm->net680[idx]); put(' ');
      FIELD680(PRINT680)
      add(L"\r\n");
#undef PRINT680
#undef WIDE680
#ifdef NEXT682
#define WIDE682(value) L##value
#define PRINT682(name, idx) field(L"lwN682" WIDE682(#name) L"=",tm->net682[idx]); put(' ');
      NET682_ROW0(PRINT682)
      add(L"\r\n");
      NET682_ROW1(PRINT682)
      add(L"\r\n");
#undef PRINT682
#undef WIDE682
#endif
#ifdef NEXT683
#define WIDE683(value) L##value
#define PRINT683(name, idx) field(L"lwN683" WIDE683(#name) L"=",tm->net683[idx]); put(' ');
      NET683_ROW0(PRINT683)
      add(L"\r\n");
      NET683_ROW1(PRINT683)
      add(L"\r\n");
#undef PRINT683
#undef WIDE683
#endif
#ifdef NEXT684
#define WIDE684(value) L##value
#define PRINT684(name, idx) field(L"lwN684" WIDE684(#name) L"=",tm->net684[idx]); put(' ');
      NET684_ROW0(PRINT684)
      add(L"\r\n");
#undef PRINT684
#undef WIDE684
#endif
#ifdef NEXT687
#define WIDE687(value) L##value
#define PRINT687(name, idx) field(L"lwN687" WIDE687(#name) L"=",tm->net687[idx]); put(' ');
      NET687_ROW0(PRINT687)
      add(L"\r\n");
#undef PRINT687
#undef WIDE687
#endif
#ifdef NEXT688
#define WIDE688(value) L##value
#define PRINT688(name, idx) field(L"lwN688" WIDE688(#name) L"=",tm->net688[idx]); put(' ');
      NET688_ROW0(PRINT688)
      add(L"\r\n");
#undef PRINT688
#undef WIDE688
#endif
      vid680_report();
#ifdef NEXT681
      ui681_report();
#endif
#elif defined(NEXT679)
      vid679_report();
#endif
    }
#endif
#ifdef NEXT617
    const Pair46Stat *ab=&x->pair;
    field(L"ncmMode=",ab->ncmMode); field(L" ncmUif=",ab->ncmUif);
    field(L" ncmCtrlIf=",ab->ncmCtrlIf); field(L" ncmDataIf=",ab->ncmDataIf); add(L"\r\n");
    field(L"ncmMacRead=",ab->ncmMacRead); field(L" ncmIdMatch=",ab->ncmIdMatch);
    field(L" ncmInTimeout=",ab->ncmInTimeout); field(L" ncmOutTimeout=",ab->ncmOutTimeout); add(L"\r\n");
    field(L"ncmOutOk=",ab->ncmOutOk); field(L" ncmFirstOutMs=",ab->ncmFirstOutMs);
    field(L" ncmFirstFrameMs=",ab->ncmFirstFrameMs); field(L" ncmRestore=",ab->ncmRestore); add(L"\r\n");
    field(L"ncmInTry=",ab->ncmInTry); field(L" ncmOutTry=",ab->ncmOutTry);
    field(L" ncmStage=",ab->ncmStage); field(L" ncmMacCtrlIf=",ab->ncmMacCtrlIf); add(L"\r\n");
#ifdef NEXT619
    field(L"mac2State=",ab->mac2State); field(L" mac4State=",ab->mac4State);
    field(L" macRelation=",ab->macRelation); add(L"\r\n");
#ifdef NEXT621
    field(L"nsOk=",ab->nsOk); field(L" echoOk=",ab->echoOk); field(L" naSeen=",ab->naSeen); field(L" echoSeen=",ab->echoSeen); add(L"\r\n");
    field(L"naMs=",ab->naMs); field(L" echoMs=",ab->echoMs); field(L" peerIpChanges=",ab->peerIpChanges); field(L" peerMacChanges=",ab->peerMacChanges); add(L"\r\n");
#ifdef NEXT623
    field(L"mdLocal=",ab->obs[0]);    field(L" mdUncertain=",ab->obs[1]);    field(L" mdSkipped=",ab->obs[2]);    field(L" mdExternal=",ab->obs[3]); add(L"\r\n");
    field(L"mdAirplay=",ab->obs[4]);    field(L" mdRaop=",ab->obs[5]);    field(L" mdControl=",ab->obs[6]);    field(L" mdCompanion=",ab->obs[7]); add(L"\r\n");
#if defined(NEXT624) || defined(NEXT625) || defined(NEXT626)
    field(L"rrA=",ab->rr[0]);    field(L" rrAAAA=",ab->rr[1]);    field(L" rrPtr=",ab->rr[2]);    field(L" rrSrv=",ab->rr[3]);    field(L" rrTxt=",ab->rr[4]); add(L"\r\n");
    field(L"rrOther=",ab->rr[5]);    field(L" rrZero=",ab->rr[6]);    field(L" rrZeroService=",ab->rr[7]);    field(L" rrAddressOnly=",ab->rr[8]);    field(L" rrEmpty=",ab->rr[9]); add(L"\r\n");
#endif
#ifdef NEXT626
    field(L"rnPtrAirplay=",ab->rn[0]);    field(L" rnPtrRaop=",ab->rn[1]);    field(L" rnPtrCtrl=",ab->rn[2]);    field(L" rnPtrComp=",ab->rn[3]);    field(L" rnPtrSvc=",ab->rn[4]);    field(L" rnPtrOther=",ab->rn[5]); add(L"\r\n");
    field(L"rnPtrZAirplay=",ab->rn[6]);    field(L" rnPtrZRaop=",ab->rn[7]);    field(L" rnPtrZCtrl=",ab->rn[8]);    field(L" rnPtrZComp=",ab->rn[9]);    field(L" rnPtrZSvc=",ab->rn[10]);    field(L" rnPtrZOther=",ab->rn[11]); add(L"\r\n");
    field(L"rnSrvAirplay=",ab->rn[12]);    field(L" rnSrvRaop=",ab->rn[13]);    field(L" rnSrvCtrl=",ab->rn[14]);    field(L" rnSrvComp=",ab->rn[15]);    field(L" rnSrvSvc=",ab->rn[16]);    field(L" rnSrvOther=",ab->rn[17]); add(L"\r\n");
    field(L"rnSrvZAirplay=",ab->rn[18]);    field(L" rnSrvZRaop=",ab->rn[19]);    field(L" rnSrvZCtrl=",ab->rn[20]);    field(L" rnSrvZComp=",ab->rn[21]);    field(L" rnSrvZSvc=",ab->rn[22]);    field(L" rnSrvZOther=",ab->rn[23]); add(L"\r\n");
    U rnNames=0;
    for(U i=0;i<8;i++) if(ab->rnPtr[i]|ab->rnPtrZ[i]|ab->rnSrv[i]|ab->rnSrvZ[i]) rnNames++;
    field(L"rnOtherNames=",rnNames); field(L" rnOtherMiss=",ab->rnMiss); add(L"\r\n");
    for(U i=0;i<8;i++) {
        field(L"rnOth",i+1); field(L"Len=",ab->rnLen[i]); add(L" ");
        field(L"rnOth",i+1); field(L"Hash=",ab->rnHash[i]); add(L" ");
        field(L"rnOth",i+1); field(L"Ptr=",ab->rnPtr[i]); add(L" ");
        field(L"rnOth",i+1); field(L"PtrZ=",ab->rnPtrZ[i]); add(L" ");
        field(L"rnOth",i+1); field(L"Srv=",ab->rnSrv[i]); add(L" ");
        field(L"rnOth",i+1); field(L"SrvZ=",ab->rnSrvZ[i]); add(L"\r\n");
    }
#endif
#ifdef NEXT627
    field(L"ncmLinkReadyMs=",ab->ncmLinkReadyMs); field(L" ncmFirstStartMs=",ab->ncmFirstStartMs);
    field(L" ncmStartCount=",ab->ncmStartCount); field(L" ncmSynAny=",ab->ncmSynAny); add(L"\r\n");
    field(L"ncmFirstNsMs=",ab->ncmFirstNsMs); field(L" ncmFirstPeerNaMs=",ab->ncmFirstPeerNaMs);
    field(L" ncmFirstSynMs=",ab->ncmFirstSynMs); field(L" ncmFirstSynPort=",ab->ncmFirstSynPort); add(L"\r\n");
    field(L"ncmFirstDataMs=",ab->ncmFirstDataMs); field(L" ncmFirstInfoMs=",ab->ncmFirstInfoMs);
    field(L" ncmMuxCount=",ab->ncmMuxCount); field(L" ncmMuxOverflow=",ab->ncmMuxOverflow); add(L"\r\n");
    for(U i=0;i<ab->ncmMuxCount && i<16;i++) {
        field(L"ncmMuxMsg",i); field(L" kind=",ab->ncmMuxKind[i]);
        field(L" len=",ab->ncmMuxLen[i]); add(L"\r\n");
    }
#endif
#ifdef NEXT628
    field(L"ncmStartAgainMs=",ab->ncmStartAgainMs);
    field(L" ncmFirstSynLocal=",ab->ncmFirstSynLocal);
    field(L" ncmIpv4=",ab->ncmIpv4); field(L" ncmArp=",ab->ncmArp); add(L"\r\n");
    field(L"ncmRs=",ab->ncmRs); field(L" ncmRa=",ab->ncmRa);
    field(L" ncmMld=",ab->ncmMld); field(L" ncmDhcp6=",ab->ncmDhcp6); add(L"\r\n");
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
    field(L"prep46=",prepDone46 && !prepFail46);
    field(L" rootBits=",prepRootBits46); field(L" rootMs=",prepRootMs46);
    field(L" hostMs=",prepHostMs46); field(L" prepCertMs=",prepCertMs46);
    field(L" provErr=",prepProvErr46); field(L" rootDer=",prepRootDerLen46);
    field(L" hostDer=",prepHostDerLen46); add(L"\r\n");
    field(L"pair46=",x->pair.result); field(L" stage=",x->pair.stage);
    field(L" preValid=",x->pair.preValid); field(L" devFmt=",x->pair.devPubFmt);
    field(L" devBits=",x->pair.devPubBits); field(L" devDer=",x->pair.devDerLen);
    field(L" attempts=",x->pair.pairAttempts); field(L" pending=",x->pair.pendingCount);
    field(L" locked=",x->pair.lockedCount); field(L" pairMs=",x->pair.pairMs);
    field(L" remoteErr=",x->pair.remoteErr); add(L"\r\n");
    field(L"tls46=",x->pair.tlsClosed && x->pair.encQueryOk);
    field(L" startSessMs=",x->pair.startSessMs); field(L" enableSsl=",x->pair.enableSsl);
    field(L" sessIdLen=",x->pair.sessIdLen); field(L" tlsErr=",x->pair.tlsErr);
    field(L" tlsVer=",x->pair.tlsVer); field(L" tlsSuite=",x->pair.tlsSuite);
    field(L" tlsMs=",x->pair.tlsMs); field(L" peerKey=",x->pair.peerKeyMatch);
    field(L" encQuery=",x->pair.encQueryOk); field(L" encBody=",x->pair.encQueryBody);
    field(L" stopSess=",x->pair.stopSessOk); field(L" tlsClosed=",x->pair.tlsClosed); add(L"\r\n");
    field(L"wipe46=",1); field(L" dllWiped=",x->pair.dllWiped); field(L" preWiped=",preWiped46);
    field(L" muxConns=",x->pair.muxConnCount); field(L" muxTx=",x->pair.txTotal);
    field(L" muxRx=",x->pair.rxTotal); field(L" muxReads=",x->pair.muxReads);
    field(L" partialAcks=",x->pair.partialAcks); add(L"\r\n");
#elif defined(PUBLIC40)
    field(L"keyFormat=",x->keyFormat); field(L" keyBits=",x->keyBits); add(L"\r\n");
#elif defined(FLOW44)
    field(L"replies=",x->replies); field(L" firstBody=",x->firstBody);
    field(L" segments=",x->segments); field(L" partialAcks=",x->partialAcks); add(L"\r\n");
#endif
    field(L"controlMs=",x->controlMs); field(L" controlUSB=",x->controlUSB);
    field(L" controlOS=",x->controlOS); add(L"\r\n");
    field(L"linkResult=",x->link.result); field(L" stage=",x->link.stage);
    field(L" io=",x->link.io); field(L" tx=",x->link.tx); field(L" rx=",x->link.rx);
    field(L" reads=",x->link.reads); field(L" flags=",x->link.flags); add(L"\r\n");
    field(L"queryResult=",x->query.result); field(L" stage=",x->query.stage);
    field(L" io=",x->query.io); field(L" tx=",x->query.tx); field(L" rx=",x->query.rx);
    field(L" reads=",x->query.reads); field(L" body=",x->query.body);
    field(L" closed=",x->query.closed); add(L"\r\n");
#endif
#ifdef COMBO28
    field(L"muxResult=",x->muxResult); field(L" muxStage=",x->muxStage);
    field(L" tx=",x->muxTX); field(L" rx=",x->muxRX); field(L" major=",x->muxMajor);
    field(L" minor=",x->muxMinor); field(L" usbError=",x->muxUSB); field(L" osError=",x->muxOS); add(L"\r\n");
#endif
#ifdef ND25
    const Nd25 *nd=&x->nd;
#ifdef ASK30
#ifdef DIRECT31
#ifdef SPLIT33
#ifdef ORDER34
    field(L"controlReady=",nd->ready); field(L" controlBlocks=",nd->controlBlocks);
    field(L" controlMs=",nd->controlMs); add(L"\r\n");
#endif
    field(L"controlBytes=",nd->controlBytes); field(L" controlReplies=",nd->control.replies);
    field(L" controlRR=",nd->control.responseRR); field(L" controlSrv=",nd->control.srv);
    field(L" controlRejected=",nd->control.rejected); field(L" wrongID=",nd->wrongID);
    field(L" wrongQuestion=",nd->wrongQuestion); add(L"\r\n");
#ifdef RETRY38
    field(L"firstMismatch=",nd->mismatch); field(L" qd=",nd->qd); field(L" an=",nd->an);
    field(L" echoMask=",nd->echo); field(L" partial=",nd->partial); field(L" partialRR=",nd->types);
    field(L" partialSrv=",nd->services); field(L" invalid=",nd->invalid); add(L"\r\n");
#endif
#elif defined(DETAIL32)
    field(L"firstMismatch=",nd->mismatch); field(L" qd=",nd->qd); field(L" an=",nd->an);
    field(L" echoMask=",nd->echo); field(L" partial=",nd->partial); field(L" partialRR=",nd->types);
    field(L" partialSrv=",nd->services); field(L" invalid=",nd->invalid); add(L"\r\n");
#endif
    field(L"multicast=",nd->group); field(L" unmatched=",nd->unmatched); field(L" neighborNS=",nd->neighbor); add(L"\r\n");
#endif
    field(L"askBytes=",nd->asked); field(L" askTail=",nd->tail); field(L" askBlocks=",nd->received);
    field(L" replies=",nd->dns.replies); field(L" responseRR=",nd->dns.responseRR);
    field(L" srv=",nd->dns.srv); field(L" rejected=",nd->dns.rejected); add(L"\r\n");
#endif
    field(L"ndPeer=",nd->peer); field(L" outOpened=",nd->opened); field(L" ndStage=",nd->stage);
    field(L" ndResult=",nd->result); field(L" dadBytes=",nd->dadBytes); field(L" nsBytes=",nd->nsBytes);
#ifdef RETRY38
    field(L" nsSent=",nd->nsSent); field(L" nsBlocks=",nd->nsBlocks);
#endif
    field(L" rxBlocks=",nd->rxBlocks); field(L" naSeen=",nd->na); field(L" matched=",nd->matched);
    field(L" usbError=",nd->usb); field(L" osError=",nd->os); field(L" ms=",nd->ms); add(L"\r\n");
#endif
#ifdef WAIT23
    timing23(x);
#endif
#ifdef RX22
    for(U i=0;i<2;i++) {
        const Rx22 *r=x->rx+i;
#ifdef NEXT644
        field(L"rxIF=",4+i*2); field(L" result=",r->result); field(L" stage=",r->stage);
#else
        field(L"rxIF=",3+i*2); field(L" result=",r->result); field(L" stage=",r->stage);
#endif
        field(L" before=",r->before); field(L" active=",r->active); field(L" opened=",r->pipe);
        field(L" bytes=",r->count); field(L" usbError=",r->usb); field(L" osError=",r->os);
        field(L" ntb=",r->ntb); field(L" frames=",r->frames);
        field(L" ipv6=",r->ipv6); field(L" ipv4=",r->ipv4);
#ifdef WAIT23
        field(L" portMs=",x->portMs[i]); field(L" inMs=",x->inMs[i]);
#endif
        field(L" restore=",r->restore); field(L" after=",r->after); add(L"\r\n");
#ifdef TRAFFIC24
        const Traffic24 *v=x->traffic+i;
#ifdef NET634
        if(i==1){
            field(L"lwAccepted=",v->net[0]); field(L" lwBytes=",v->net[1]);
            field(L" lwFin=",v->net[2]); field(L" lwErrors=",v->net[3]);
            field(L" lwState=",v->net[4]); field(L" lwRetries=",v->net[5]); add(L"\r\n");
            field(L"lwMs=",v->elapsed); field(L" lwIdle=",v->timeouts);
            field(L" lwDrop=",v->layout); field(L" lwTx=",v->tries); field(L" lwSyn7000=",v->synPort7000); add(L"\r\n");
            field(L"lwMac=",v->macState); field(L" lwRxBlocks=",v->net[6]);
            field(L" lwRxPad=",v->net[7]); field(L" lwRxMulti=",v->net[8]);
            field(L" lwTxPad=",v->net[9]); add(L"\r\n");
#ifdef NET635
            field(L"lwErr=",v->net[10]); field(L" lwMaxFrame=",v->net[11]); add(L"\r\n");
#endif
#ifdef NET636
            field(L"lwTail=",v->net[12]); field(L" lwTailNZ=",v->net[13]); add(L"\r\n");
#endif
        }
#elif defined(PASSIVE630)
        if(i==1) {
            field(L"windowIF=",5); field(L" tries=",v->tries); field(L" timeouts=",v->timeouts);
            field(L" elapsed=",v->elapsed); field(L" v4=",v->ipv4); field(L" arp=",v->arp); add(L"\r\n");
            field(L"synTotal=",v->synTotal); field(L" synRef=",v->synRef);
            field(L" synRef7000=",v->synRef7000); field(L" synPort7000=",v->synPort7000);
            field(L" firstSynMs=",v->firstSynMs); field(L" firstSynPort=",v->firstSynPort);
            field(L" firstSynRef=",v->firstSynRef); add(L"\r\n");
        }
#endif
#ifdef DNS26
        const Dns26 *d=&v->dns;
#ifdef RECORD27
        field(L"recordIF=",3+2*i); field(L" qTypes=",d->qTypes);
        field(L" queryTypes=",d->probeTypes); field(L" replyTypes=",d->replyTypes); add(L"\r\n");
#endif
        field(L"dnsIF=",3+2*i); field(L" queries=",d->queries); field(L" replies=",d->replies);
        field(L" rejected=",d->rejected); field(L" questions=",d->questions);
        field(L" queryRR=",d->queryRR); field(L" responseRR=",d->responseRR);
        field(L" goodbye=",d->goodbye); field(L" srv=",d->srv); add(L"\r\n");
#endif
        field(L"trafficIF=",3+2*i); field(L" blocks=",v->blocks); field(L" bytes=",v->bytes);
        field(L" frames=",v->frames); field(L" firstMs=",v->firstMs); field(L" lastMs=",v->lastMs);
        field(L" tail=",v->tail); field(L" tailUsb=",v->tailUsb); field(L" tailOs=",v->tailOs);
        field(L" layout=",v->layout); add(L"\r\n");
        field(L"ip6=",v->ip6); field(L" shortIP=",v->shortIP); field(L" zeroSrc=",v->zeroSrc);
        field(L" linkSrc=",v->linkSrc); field(L" multi=",v->multi); field(L" ext=",v->ext);
        field(L" fragment=",v->fragment); field(L" other=",v->other); add(L"\r\n");
        field(L"checked=",v->checked); field(L" badSum=",v->badSum); field(L" badBody=",v->badBody);
        field(L" linkOK=",v->linkOK); field(L" icmp=",v->icmp); field(L" udp=",v->udp);
        field(L" tcp=",v->tcp); field(L" mdnsPort=",v->mdns); field(L" dhcpPorts=",v->dhcp); add(L"\r\n");
        field(L"rs=",v->rs); field(L" ra=",v->ra); field(L" ns=",v->ns); field(L" na=",v->na);
        field(L" dadHint=",v->dad); field(L" mld=",v->mld); add(L"\r\n");
#endif
    }
#endif
#endif
    field(L"transition=",x->attempted); field(L" requestCode=",x->code);
    field(L" reply=",x->reply); field(L" bytes=",x->count);
    field(L" usbError=",x->usb); field(L" osError=",x->os); add(L"\r\n");
    field(L"nextCallback=",p->gate==DONE12); field(L" nextStatus=",p->status);
    field(L" nextConfigs=",p->configs); field(L" nextActive=",p->config);
    field(L" nextScan=",p->mode.result); field(L" nextOp=",p->mode.op);
    field(L" nextIndex=",p->mode.index); field(L" nextUsbError=",p->mode.usb);
    field(L" nextOsError=",p->mode.os); field(L" nextCleanup=",p->mode.cleanup); add(L"\r\n");
    if(p->mode.result==1) {
        field(L"nextModeReply=",p->mode.reply[0]);
        for(U j=1;j<4;j++) field(L",",p->mode.reply[j]);
        add(L"\r\n");
    }
    for(U i=0;i<8;i++) {
        const Config19 *r=p->mode.rows+i;
        const Net20 *d=x->network+i;
        if(r->value) {
            field(L"postIndex=",i); field(L" value=",r->value);
            field(L" length=",r->length); field(L" interfaces=",r->interfaces);
            field(L" muxBulk=",r->features&1); field(L" ncmControl=",!!(r->features&2));
            field(L" cdcDataBulk=",!!(r->features&4)); field(L" iphethBulk=",!!(r->features&8));
            add(L"\r\n");
        }
        if(d->bulkIn && d->bulkOut) {
            field(L"unionIndex=",i); field(L" ctrlIF=",d->control);
            field(L" notify=",d->interrupt); field(L" dataIF=",d->data);
            field(L" alt=",d->alt); field(L" in=",d->bulkIn); field(L" out=",d->bulkOut);
            field(L" inMax=",d->inSize); field(L" outMax=",d->outSize); add(L"\r\n");
        }
    }
}
static const C *transition20(void) {
    const Session20 *x=session20();
    const Snapshot *p=&x->after;
#ifdef RX22
    if(p->mode.cleanup&32) return L"接口复原未确认，请拔手机并拍照";
#endif
    if(p->mode.cleanup) return L"USB 释放有异常，请保存并拍照";
#ifdef WAIT23
    if(stopping23) return L"检测已停止，请保存报告";
#endif
    if(p->gate==DONE12) {
        if(p->status!=VALID12) return L"再次回调，配置未确认";
#ifdef NTB21
#ifdef NEXT644
        if(p->config==6) {
#else
        if(p->config==5) {
#endif
#ifdef RX22
            const Rx22 *a=x->rx,*b=a+1;
#ifdef CONTROL39
            if(p->mode.stop || a->result==9 || b->result==9) return L"检测已停止，请保存报告";
#ifdef PAIR46
            if(x->pair.result==1 && x->pair.encQueryOk && x->pair.stopSessOk &&
               x->pair.tlsClosed && x->query.closed && x->pair.dllWiped && preWiped46) {
#ifdef IDENT51
#if defined(NEXT60)
#ifdef NEXT65
#ifdef NEXT637
#ifdef NEXT644
                if(x->pair.lwReserved==2) return L"接口 4 复原异常，请保存报告";
                if(x->pair.lwErr || x->pair.lwErrors) return L"接口 4 网络异常，请保存报告";
#else
                if(x->pair.lwReserved==2) return L"接口 5 复原异常，请保存报告";
                if(x->pair.lwErr || x->pair.lwErrors) return L"接口 5 网络异常，请保存报告";
#endif
                if(x->pair.startResult==1) {
                    if(x->pair.lwBytes) return L"TCP 已收到数据，尚未投屏";
                    if(x->pair.lwAccepted) return L"TCP 7000 已建立，未收到数据";
                    if(x->pair.lwSyn7000) return L"已收到 TCP SYN，握手未完成";
                    return L"已发送启动请求，未见 TCP SYN";
                }
#elif defined(NEXT617)
                if(x->pair.ncmRestore==2) return L"接口 5 复原异常，请保存并拍照";
#ifdef NEXT620
                if(x->pair.ncmStage==1 && !x->pair.ncmMacRead)
                    return L"地址未读全或相同，本轮无效，请保存报告";
#endif
                if(x->pair.ncmStage && !x->pair.ncmOpen) return L"网络接口准备失败，请保存报告";
#endif
                if(x->pair.startResult==1) {
#ifdef NEXT614
#ifdef NEXT617
                    if(x->pair.ncmRtspInfo) return L"已响应 RTSP /info，尚未投屏";
#else
                    if(x->pair.ncmRtspInfo) return L"已响应 RTSP /info，尚未配对";
#endif
                    if(x->pair.ncmTcpEstablished) return L"TCP 7000 已建立，等待 RTSP";
                    if(x->pair.ncmTcpSynAck) return L"已发送 TCP SYN-ACK";
#endif
                    if(x->pair.ncmSyn) return L"已收到 AirPlay TCP SYN，尚未握手";
#ifdef NEXT610
#ifdef NEXT617
                    if(!x->pair.ncmFrames && x->pair.ncmOutTimeout && !x->pair.ncmOutOk)
                        return L"无网络帧，发送超时";
                    if(!x->pair.ncmFrames) return L"观测结束，未收到 IPv6 帧";
                    if(!x->pair.ncmOutOk) return L"收到 IPv6 帧，未成功发送";
                    if(x->pair.ncmProbeSent && (x->pair.ncmPeerNa || x->pair.ncmEchoReply))
                        return L"手机已回应 IPv6，未发起 TCP 连接";
                    return L"收到 IPv6 帧，未见 TCP 连接";
#else
                    if(x->pair.ncmPeerNa || x->pair.ncmEchoReply) return L"NCM IPv6 对端可达，尚未建立 AirPlay";
                    if(x->pair.ncmProbeSent) return L"已发送 IPv6 探测，等待回复";
#endif
#endif
#ifdef NEXT66
                    if(x->pair.ncmMdnsReply) return L"已回复 AirPlay mDNS，等待连接";
#endif
                    if(x->pair.ncmOpen) return L"已打开 NCM，等待 AirPlay 连接";
                    return L"已发送 CarPlayStartSession，NCM 未打开";
                }
#endif
#ifdef NEXT64
                if(x->pair.startResult==1) return L"已发送 CarPlayStartSession，尚未建立 AirPlay";
                if(x->pair.startResult==2 || x->pair.startResult==3) return L"CarPlayStartSession 发送失败，请保存报告";
#endif
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->pair.authResult!=1?L"认证未通过，请保存报告":
                    x->pair.postIdResult==1?
                        (x->pair.postAfterKind==0x4300?L"v1 认证与识别通过，收到 CarPlay 可用性":L"v1 认证与识别通过"):
                    x->pair.postIdResult==2?L"v1 识别被手机回绝，请保存报告":
                    x->pair.postIdResult==4?L"等待识别结果超时，请保存报告":
                    x->pair.postIdResult==5?L"识别后收到其他消息，请保存报告":
                    x->pair.postIdResult==6?L"识别结果收发异常，请保存报告":
                    x->pair.postResult==3?L"认证通过，收到其他后续消息":
                    x->pair.postResult==4?L"认证后收发异常，请保存报告":
                    x->pair.postResult==5?L"认证后检测已停止":
                    x->pair.postResult==2?L"认证通过，已主动发送识别信息":
                    L"v1 认证后流程未确认，请保存报告";
#elif defined(V1AUTH59)
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->pair.authResult==1?L"v1 MFi 认证通过":
                    x->pair.authResult==2?L"MFi 认证被手机回绝，请保存报告":
                    x->pair.authResult==8?L"未加载 mfi-identity 认证身份，未认证":
                    x->pair.authResult==4?L"等待 MFi 认证消息超时，请保存报告":
                    x->pair.authResult==5?L"MFi 认证消息格式不符，请保存报告":
                    x->pair.authResult==9?L"MFi 认证挑战签名失败，请保存报告":
                    (x->pair.authResult==6 || x->pair.authResult==7)?L"MFi 认证收发或停止异常，请保存报告":
                    x->synResult!=1?L"iAP2 同步未确认，请保存报告":
                    L"v1 认证未完成，请保存报告";
#elif defined(V158)
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->synResult!=1?L"同步未确认，请保存报告":
                    x->cmResult==2?L"控制会话 v1 未匹配，请保存报告":
                    x->cmResult==3?L"等待控制消息超时，请保存报告":
                    x->cmResult!=1?L"控制消息未确认，请保存报告":
                    x->cmRequest==1?L"收到证书请求，未回复":
                    x->cmRequest==2?L"收到挑战响应请求，未回复":
                    x->cmKind==1?L"收到识别请求，未回复":L"收到其他控制消息，未回复";
#elif defined(MFI55)
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->pair.authResult==1?L"设备识别与 MFi 认证通过":
                    x->pair.authResult==2?L"MFi 认证被手机拒绝，请保存报告":
                    x->pair.authResult==8?L"未加载 mfi-identity 认证身份，未认证":
                    x->pair.authResult==4?L"等待 MFi 认证消息超时，请保存报告":
                    x->pair.authResult==5?L"MFi 认证消息格式不符，请保存报告":
                    x->pair.authResult==9?L"MFi 认证挑战签名失败，请保存报告":
                    (x->pair.authResult==6 || x->pair.authResult==7)?L"MFi 认证收发或停止异常，请保存报告":
                    (x->idResult==13 || x->idFollow==2)?L"收到 CarPlay 通知，请保存报告":
                    x->idResult==1?L"设备识别已接受，未完成认证":
                    x->idResult==2?L"设备识别被拒绝，请保存报告":
                    (x->idResult==3 || x->cmKind==2)?L"收到认证请求，未回复":
                    x->idResult==6?L"等待识别结果超时，请保存报告":L"设备识别未确认，请保存报告";
#else
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
#ifdef POWER57
                    x->idFollow==7?L"识别已接受，收到电量消息":
                    x->idResult==14?L"收到电量消息，识别未确认":
#endif
                    x->idFollow==1?L"识别已接受，收到认证请求":
                    (x->idResult==13 || x->idFollow==2)?L"收到 CarPlay 通知，请保存报告":
                    x->idResult==1?L"设备识别已接受，未认证":
                    x->idResult==2?L"设备识别被拒绝，请保存报告":
                    (x->idResult==3 || x->cmKind==2)?L"收到认证请求，未回复":
                    x->idResult==6?L"等待识别结果超时，请保存报告":L"设备识别未确认，请保存报告";
#endif
            }
            if(x->pair.result==16) return L"CarKit 请求未完成，请保存报告";
#elif defined(CSM50)
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->synResult!=1?L"同步未确认，请保存报告":
                    x->cmResult==1?(x->cmKind==1?L"收到识别请求，未回复":
                        x->cmKind==2?L"收到认证请求，未回复":L"已收到首条控制消息，未回复"):
                    x->cmResult==3?L"等待控制消息超时，请保存报告":L"控制消息未确认，请保存报告";
            if(x->pair.result==16) return L"CarKit 请求未完成，请保存报告";
#elif defined(ISYN49)
                return x->svcResult!=1?L"连接或关闭未确认，请保存报告":
                    x->synResult==1?L"收到 iAP2 同步应答，已发确认":
                    x->synResult==3?L"等待同步应答超时，请保存报告":L"同步未确认，请保存报告";
            if(x->pair.result==16) return L"CarKit 请求未完成，请保存报告";
#elif defined(KTLS48)
                return x->svcResult==1?L"CarKit 加密连接验证通过":
                    x->svcResult==2?L"服务未要求加密，已跳过连接":L"CarKit 连接未确认，请保存报告";
            if(x->pair.result==16) return L"CarKit 请求未完成，请保存报告";
#elif defined(KIT47)
                return x->kitResult==1?L"CarKit 返回有效端口，未连接":L"CarKit 未确认，请保存报告";
            if(x->pair.result==16) return L"CarKit 请求未完成，请保存报告";
#else
                return L"配对与 TLS 1.2 加密查询通过，密钥已清零";
#endif
            if(x->pair.result==6) return L"手机拒绝配对，密钥已清零";
            if(x->pair.result==7) return L"手机锁屏超时，密钥已清零";
            if(x->pair.result==8) return L"等待点信任超时，密钥已清零";
            if(x->pair.result==10) return L"手机返回配对错误，密钥已清零";
            if(x->pair.result==12 || x->pair.result==13) return L"TLS 1.2 握手失败，密钥已清零";
            if(x->pair.result) return L"配对或会话未完成，请保存报告";
#elif defined(PUBLIC40)
            if(x->query.result==1 && x->query.closed) return L"已确认手机公钥格式，未配对";
            if(x->query.stage) return L"公钥格式未确认，请保存报告";
#elif defined(FLOW44)
            if(x->query.result==1 && x->query.closed && x->replies==2) return L"两次手机控制查询成功，分段通过";
            if(x->replies) return L"已收到回复，连续查询未完成";
#else
            if(x->query.result==1 && x->query.closed) return L"接口 3 开启时，手机控制查询成功";
#endif
            if(x->query.stage) return L"服务查询未完成，请保存报告";
            if(x->link.stage) return L"控制连接未确认，请保存报告";
            if(x->muxResult) return L"USBMUX 2.0 未确认，请保存报告";
#endif
#ifdef TRAFFIC24
#ifdef ND25
#ifdef ASK30
            if(x->nd.dns.responseRR&3) return L"已验证手机回应，看到 CarPlay 服务标识";
#ifdef DIRECT31
            if(x->nd.dns.replies) return L"已验证手机的单播应答，请保存报告";
#endif
#ifdef ORDER34
            if(x->nd.matched && !x->nd.ready) return L"已验证手机邻居回应，对照未通过，跳过目标查询";
#endif
            if(x->nd.asked && x->nd.matched) return L"已验证手机回应，请保存查询报告";
#endif
            if(x->nd.matched) return L"已验证手机的 IPv6 邻居回应";
            if(x->nd.result==15) return L"临时地址可能冲突，已停止发送";
            if(x->nd.nsBytes==116) return L"请求已发送，未确认手机回应";
            if(x->nd.stage) return L"双向测试未完成，请保存报告";
            if(x->traffic[1].checked) return L"已收到数据，未找到符合条件的来源";
#endif
            const Traffic24 *v=x->traffic+1;
#ifdef NET634
            if(b->result!=1)return L"网络运行中断，请保存报告";
            if(v->net[1])return L"TCP 已收到数据，请保存报告";
            if(v->net[0])return L"TCP 已建立，请保存报告";
            return L"未建立 TCP 连接，请保存报告";
#elif defined(PASSIVE630)
            if(p->mode.stop || b->result==9) return L"已停止观察，请保存报告";
            if(v->tail==14) return L"达到读取上限，请保存报告";
            if(v->tail==13) {
                if(v->synTotal) return L"接口 5 收到 TCP SYN，请保存报告";
                if(v->tcp) return L"收到 TCP 流量，未见 SYN";
                if(v->blocks) return L"已收到数据，未见有效 IPv6 TCP";
                return L"接口 5 观察结束，未收到数据";
            }
            if(v->tries) return L"接口 5 观察中断，请保存报告";
#endif
#ifdef COMBO28
#ifdef COEX29
            if(x->muxResult==1 && x->preChecked && x->postChecked) return L"USBMUX 查询前后均收到有效 IPv6 数据";
            if(x->muxResult==1 && v->checked) return L"收到 IPv6 和 USBMUX 回应，请保存报告";
#else
            if(x->muxResult==1 && v->checked) return L"配置 5 收到 IPv6 和 USBMUX 版本回应";
            #endif
            if(x->muxResult==1) return L"收到 USBMUX 版本，网络待确认";
            if(x->muxResult) return L"USBMUX 未确认，请保存报告";
#endif
            if(v->tail==9) return L"后续接收已停止，首包已记录";
            if(v->tail && v->tail!=6 && v->tail<13) return L"后续接收异常，首包已记录";
#ifdef DNS26
            const Dns26 *d=&v->dns;
            if(d->responseRR&3) return L"回应中有 CarPlay 相关标识";
            if((d->questions|d->queryRR)&3) return L"查询中有 CarPlay 相关标识";
            if((d->questions|d->queryRR|d->responseRR)&12) return L"发现 AirPlay 或音频服务标识";
#ifdef RECORD27
            if(d->responseRR&240) return L"回应中有 iPhone 服务标识";
            if((d->queryRR|d->questions)&240) return L"查询中有 iPhone 服务标识";
            if((d->responseRR|d->queryRR|d->questions)&768) return L"有其他服务记录，请保存报告";
            if(d->replyTypes&3) return L"收到地址记录，请保存报告";
#endif
            if(d->queries || d->replies) return L"已解析 mDNS，未见目标标识";
#endif
            if(v->checked && v->blocks>1) return L"接口 5 收到多组数据，已验证 IPv6 报文";
            if(v->checked) return L"接口 5 收到校验通过的 IPv6 数据";
            if(v->ip6) return L"已读 IPv6 头，请保存报告";
#endif
            if(a->ipv6 || b->ipv6) return L"收到标有 IPv6 的网络帧";
            if(a->frames || b->frames) return L"已收到 NCM 网络帧";
            if(a->count || b->count) return L"收到数据，帧格式待核对";
            if(a->pipe && b->pipe && a->result==6 && b->result==6)
                return L"两路已打开，等待数据超时";
            if(a->result || b->result) return L"接口接收未完成，请保存报告";
            if(x->ntb[0].result==1 && x->ntb[1].result==1) return L"特征不符，跳过数据接收";
#endif
            if(x->ntb[0].result==1 && x->ntb[1].result==1) return L"配置 5，已读两组 NCM 参数";
            if(x->ntb[0].result==1) return L"配置 5，已读一组 NCM 参数";
            return L"配置 5 已启用，参数未确认";
        }
#endif
        for(U i=0;i<8;i++) if(p->mode.rows[i].features&2)
            return L"再次回调，发现 NCM 接口标识";
        if(p->mode.result!=1 && p->mode.op!=3) return L"再次回调，配置读取未完成";
        return L"再次回调，仍未发现 NCM";
    }
    if(x->code==9 || p->mode.stop) return L"已停止，未确认模式变化";
    if(x->code!=1) return L"请求未确认，未收到再次回调";
    if(x->reply!=0) return L"手机返回非零值，请保存报告";
    return L"手机已应答，未收到再次回调";
}
#ifndef WAIT23
// Close an idle slot atomically. If a callback already owns it, wait for it
// to retire before allowing the user to remove the phone.
static int retired20(Snapshot *p) {
    if(p->gate==DONE12) return 1;
    if(!InterlockedCompareExchange(&p->step,0xffffffffu,0)) {
        p->gate=0;
        return 1;
    }
    p->mode.stop=1;
    return 0;
}
static void tick20(U h,int cancel) {
    Session20 *x=session20();
    Snapshot *p=&x->after;
    U now=GetTickCount(),elapsed=now-started;
    if(cancel) { snap->mode.stop=1; p->mode.stop=1; }
#ifdef NTB21
    if(x->prefStage==1 && !cancel && elapsed<WAIT_SECONDS*1000) {
        U rc=prefer21(x);
        x->prefError=rc;
        InterlockedCompareExchange(&x->prefStage,rc?3:2,1);
    }
#endif
    if(snap->gate!=DONE12) {
        if(cancel || elapsed>=WAIT_SECONDS*1000) {
            if(retired20(snap)) {
                finish12(h,cancel?L"stop":L"timeout");
                return;
            }
            note=L"等待系统释放 USB，请勿拔线。";
        } else {
            remaining=WAIT_SECONDS;
            while(elapsed>=1000) { elapsed-=1000; remaining--; }
        }
    } else {
        if(!waiting20) { waiting20=1; wait20=now; }
        U since=now-wait20;
        if(p->gate==DONE12) { finish12(h,L"secondCallback"); return; }
        if(cancel || p->mode.stop || snap->mode.stop || !x->attempted ||
           snap->mode.cleanup || (x->code==1 && x->reply) || since>=12000) {
            if(retired20(p)) {
                finish12(h,cancel?L"stop":!x->attempted?L"callback":
                       since>=12000?L"secondTimeout":L"transitionEnd");
                return;
            }
            note=L"等待系统释放 USB，请勿拔线。";
        } else {
            remaining=12;
            while(since>=1000) { since-=1000; remaining--; }
            note=L"如提示安装驱动，请取消。请勿拔线。";
        }
    }
    InvalidateRect(h,0,0);
}
#endif
