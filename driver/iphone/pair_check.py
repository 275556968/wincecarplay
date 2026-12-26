"""Offline CEProbe report checker; SD 6.73 reports selected metadata only."""
import argparse
from codecs import BOM_UTF16_BE, BOM_UTF16_LE
from pathlib import Path

if __package__:
    from . import report673, report674, report675, report676, report681, report682, report683, report684, report685, report686, report687, report688, report689, report690, report691, report692, report693, report694, report695, report696, report697
    from . import link668, link666, link663, link662, link661, link660, postm4_667, postm4_658, postm4_657, postm4_656, verify655, events654, delivery653, first652, passive630, cdc31_check, host634_check, host635_check, host636_check
else:
    import report673, report674, report675, report676, report681, report682, report683, report684, report685, report686, report687, report688, report689, report690, report691, report692, report693, report694, report695, report696, report697
    import link668, link666, link663, link662, link661, link660, postm4_667, postm4_658, postm4_657, postm4_656, verify655, events654, delivery653, first652, passive630, cdc31_check, host634_check, host635_check, host636_check
HEADER631 = "CEProbe 6.31 / "

FORBIDDEN = (
    "BEGIN ",
    "PRIVATE KEY",
    "-----",
    "SessionID",
    "EscrowBag",
    "HostID",
    "SystemBUID",
    "WiFiAddress",
    "<plist",
    "<dict>",
    "com.apple.mobile.lockdown",
    "\nMII",
)
VALID_SUITES = {"49199", "49200", "156", "157"}
# The 5.8 control-v1 observer never enters the identification stage.  Keep
# the complete row so a missing counter cannot be interpreted as a zero.
IDLE_IDENT_58 = dict.fromkeys((
    "idResult sent tx rx length frames ackOnly mask other follow rejectedCaps "
    "cancel cancelIO rejectedSent powerCheck io elapsedMs"
).split(), "0")


# LAB rows can look like authentication evidence when pasted into a real report.
LAB_FIELDS = frozenset("labOnly liveAuth sampleOK verifyOK rejectBad checksPass case".split())
OBSERVER_FIELDS = {
    "synResult": frozenset(("synResult sent marker bytes valid ack window limit sessions "
                            "controlVer offered io elapsedMs").split()),
    "cmResult": frozenset(("cmResult kind request length bytes frames ackOnly "
                           "repeat io elapsedMs").split()),
    "idResult": frozenset(IDLE_IDENT_58),
}


# Only compare in-session counters. The later rxIF=3/5 rows belong to a
# separate receive check and must not be mistaken for AirPlay traffic.
HEADER617 = "CEProbe 6.17 / "
HEADER618 = "CEProbe 6.18 / "
HEADER619 = "CEProbe 6.19 / "
HEADER620 = "CEProbe 6.20 / "
AB_HEADERS = (HEADER617, HEADER618, HEADER620)
HEADER621 = "CEProbe 6.21 / "
HEADER622 = "CEProbe 6.22 / "
HEADER623 = "CEProbe 6.23 / "
HEADER624 = "CEProbe 6.24 / "
HEADER625 = "CEProbe 6.25 / "
HEADER626 = "CEProbe 6.26 / "
HEADER627 = "CEProbe 6.27 / "
HEADER628 = "CEProbe 6.28 / "
HEADER629 = "CEProbe 6.29 / "
HEADER637 = "CEProbe 6.37 / "
HEADER638 = "CEProbe 6.38 / "
HEADER639 = "CEProbe 6.39 / "
HEADER640 = "CEProbe 6.40 / "
HEADER641 = "CEProbe 6.41 / "
HEADER642 = "CEProbe 6.42 / "
HEADER643 = "CEProbe 6.43 / "
HEADER644 = "CEProbe 6.44 / "
HEADER645 = "CEProbe 6.45 / "
HEADER646 = "CEProbe 6.46 / "
HEADER647 = "CEProbe 6.47 / "
HEADER648 = "CEProbe 6.48 / "
HEADER649 = "CEProbe 6.49 / "
HEADER650 = "CEProbe 6.50 / "
HEADER651 = "CEProbe 6.51 / "
HEADER652 = "CEProbe 6.52 / "
HEADER653 = "CEProbe 6.53 / "
HEADER654 = "CEProbe 6.54 / "
HEADER655 = "CEProbe 6.55 / "
HEADER656 = "CEProbe 6.56 / "
HEADER657 = "CEProbe 6.57 / "
HEADER658 = "CEProbe 6.58 / "
HEADER659 = "CEProbe 6.59 / "
HEADER660 = "CEProbe 6.60 / "
HEADER661 = "CEProbe 6.61 / "
HEADER662 = "CEProbe 6.62 / "
HEADER663 = "CEProbe 6.63 / "
HEADER664 = "CEProbe 6.64 / "
HEADER665 = "CEProbe 6.65 / "
HEADER666 = "CEProbe 6.66 / "
HEADER667 = "CEProbe 6.67 / "
HEADER668 = "CEProbe 6.68 / "
SCHED645_FIELDS = (
    "lwS645Armed", "lwS645Svc", "lwS645InMs", "lwS645MaxNoIn",
    "lwS645OutTo", "lwS645OutStop", "lwS645InTo", "lwS645InStop",
    "lwS645OutMaxMs", "lwS645PollMs", "lwS645MaxPoll",
)
NCM646_FIELDS = (
    "lwN646InTry", "lwN646InOk", "lwN646InErr",
    "lwN646FltTry", "lwN646FltOk", "lwN646FltErr",
    "lwN646IntOpen", "lwN646IntSub", "lwN646IntEvt",
    "lwN646LinkUp", "lwN646LinkMs", "lwN646Speed", "lwN646Restate",
)
NCM647_FIELDS = (
    "lwN647FirstEth", "lwN647Arp", "lwN647Ipv4", "lwN647OtherEth",
    "lwN647V4Udp", "lwN647V4Tcp", "lwN647V4Syn", "lwN647V4Syn7000",
    "lwN647V4Icmp", "lwN647V4Dhcp", "lwN647V4Mdns",
)
NCM648_FIELDS = (
    "lwN648LastRxMs", "lwN648PostAccBlocks", "lwN648PostAccV6",
    "lwN648PostAccNonIP", "lwN648PostAccTx", "lwN648TcpFlags",
    "lwN648TcpMaxPay", "lwN648FragProto", "lwN648TcpState",
    "lwN648FirstMethod", "lwN648FirstPath",
)
NCM649_FIELDS = (
    "lwN649ReqCount", "lwN649M1Flags", "lwN649M1Len", "lwN649M2Sent",
    "lwN649M3Seen", "lwN649M3Ok", "lwN649M4Sent", "lwN649M5Seen",
    "lwN649M5DecOk", "lwN649M6Sent", "lwN649PvSeen", "lwN649PvM1Len",
    "lwN649LastErr", "lwN649StageMs",
)
NCM651_FIELDS = (
    "lwN651M1Method", "lwN651M4MfiSent", "lwN651M4Len",
    "lwN651M4MfiErr", "lwN651PostM4Bytes", "lwN651PostM4First",
)
TIMING640_TRIGGERS = ("lwTFlags", "lwTRxMs", "lwTSaMs", "lwTPoll",
                     "lwTPre0Ms", "lwTCtl0Ms", "lwTNDState")
TIMING640_FIELDS = tuple(
    "lwTFlags lwTReady lwTBootMs lwTReadyMs lwTStartAtMs lwTStartDoneMs lwTPumpMs lwTInMs "
    "lwTRxMs lwTOutFullMs lwTNsMs lwTFrNsMs lwTNaSeenMs lwTNaMatchMs lwTSynMs "
    "lwTSaMs lwTAcceptedMs lwTDataMs lwTClosedMs lwTPreFirstMs lwTPreIdMs lwTMaxGap "
    "lwTPumpCalls lwTInSubmits lwTPoll lwTPollMsg lwTPollTimeout lwTPollError "
    "lwTPollStored lwTPollMore lwTPre0Ms lwTPre1Ms lwTPre2Ms lwTPre3Ms lwTPre4Ms "
    "lwTPre5Ms lwTPre6Ms lwTPre7Ms lwTPre8Ms lwTPre9Ms lwTPre10Ms lwTPre11Ms "
    "lwTPre12Ms lwTPre13Ms lwTPre14Ms lwTPre15Ms lwTCtl0Ms lwTCtl0Kind lwTCtl0Len lwTCtl1Ms "
    "lwTCtl1Kind lwTCtl1Len lwTCtl2Ms lwTCtl2Kind lwTCtl2Len lwTCtl3Ms lwTCtl3Kind "
    "lwTCtl3Len lwTNDState lwTNDSeen lwTNDChanges lwTNDQueued lwTDstAny lwTDstTCP "
    "lwTDst7000 lwTDstUDP lwTDstICMP6".split())
RR_ROWS = ("rrA rrAAAA rrPtr rrSrv rrTxt", "rrOther rrZero rrZeroService rrAddressOnly rrEmpty")
RN_CLASSES = ("Airplay", "Raop", "Ctrl", "Comp", "Svc", "Other")
RN_ROWS = (
    "rnPtrAirplay rnPtrRaop rnPtrCtrl rnPtrComp rnPtrSvc rnPtrOther",
    "rnPtrZAirplay rnPtrZRaop rnPtrZCtrl rnPtrZComp rnPtrZSvc rnPtrZOther",
    "rnSrvAirplay rnSrvRaop rnSrvCtrl rnSrvComp rnSrvSvc rnSrvOther",
    "rnSrvZAirplay rnSrvZRaop rnSrvZCtrl rnSrvZComp rnSrvZSvc rnSrvZOther",
    "rnOtherNames rnOtherMiss",
)
MUX627_ROWS = (
    "ncmLinkReadyMs ncmFirstStartMs ncmStartCount ncmSynAny",
    "ncmFirstNsMs ncmFirstPeerNaMs ncmFirstSynMs ncmFirstSynPort",
    "ncmFirstDataMs ncmFirstInfoMs ncmMuxCount ncmMuxOverflow",
)
MUX628_ROWS = (
    "ncmStartAgainMs ncmFirstSynLocal ncmIpv4 ncmArp",
    "ncmRs ncmRa ncmMld ncmDhcp6",
)
OBS_ROWS = ("mdLocal mdUncertain mdSkipped mdExternal", "mdAirplay mdRaop mdControl mdCompanion")
SINGLE_HEADERS = (HEADER619, HEADER621, HEADER622, HEADER623, HEADER624, HEADER625, HEADER626, HEADER627, HEADER628, HEADER629, HEADER637, HEADER638, HEADER639, HEADER640, HEADER641, HEADER642, HEADER643, HEADER644, HEADER645, HEADER646, HEADER647, HEADER648, HEADER649, HEADER650, HEADER651, HEADER652, HEADER653, HEADER654, HEADER655, HEADER656, HEADER657, HEADER658, HEADER659, HEADER660, HEADER661, HEADER662, HEADER663, HEADER664, HEADER665, HEADER666, HEADER667, HEADER668)
NCM_HEADERS = AB_HEADERS + SINGLE_HEADERS
REPLY_ROWS = ("nsOk echoOk naSeen echoSeen", "naMs echoMs peerIpChanges peerMacChanges")
NCM617_ROWS = (
    "startResult startLen startMs startIO startSeqCount",
    "ncmOpen ncmBlocks ncmFrames ncmNs ncmNa ncmSyn ncmMs ncmErr",
    "ncmMdns ncmMdnsQuery ncmMdnsReply ncmUdpOther ncmTcpOther ncmIcmpOther",
    "ncmMdnsAnnounce",
    "ncmPeer ncmProbeSent ncmPeerNa ncmEchoReply",
    "ncmStartRetry",
    "ncmTcpSynAck ncmTcpEstablished ncmRtspInfo ncmTcpData",
    "ncmNextMethod ncmNextPath ncmNextLen",
    "ncmMode ncmUif ncmCtrlIf ncmDataIf",
    "ncmMacRead ncmIdMatch ncmInTimeout ncmOutTimeout",
    "ncmOutOk ncmFirstOutMs ncmFirstFrameMs ncmRestore",
    "ncmInTry ncmOutTry ncmStage ncmMacCtrlIf",
)


def _first_syn_destination(data):
    """Describe only the first counted SYN, independently of later target traffic."""
    if not data["ncmOpen"]:
        return "not-observed"
    if "ncmSynAny" not in data:
        return "not-recorded"
    if not data["ncmSynAny"]:
        return "none"
    # 6.27 counted local destinations only. 6.28+ records the address class.
    if data.get("ncmFirstSynLocal") == 2:
        return "other-address"
    return "local-7000" if data["ncmFirstSynPort"] == 7000 else "local-other-port"


def _ncm617(lines):
    """Read one complete, numeric A/B observation; never echo raw report data."""
    rows = {row.split()[0]: row.split() for row in NCM617_ROWS}
    rows["selectedMode"] = ["selectedMode"]  # optional early UI marker
    single = lines[0].lstrip("\ufeff").startswith(HEADER619)
    next629 = lines[0].lstrip("\ufeff").startswith(HEADER629)
    next628 = next629 or lines[0].lstrip("\ufeff").startswith(HEADER628)
    next627 = next628 or lines[0].lstrip("\ufeff").startswith(HEADER627)
    precise = lines[0].lstrip("\ufeff").startswith((HEADER621, HEADER622, HEADER623, HEADER624, HEADER625, HEADER626, HEADER627, HEADER628, HEADER629))
    source_test = precise or lines[0].lstrip("\ufeff").startswith(HEADER620)
    observe = lines[0].lstrip("\ufeff").startswith((HEADER623, HEADER624, HEADER625, HEADER626, HEADER627, HEADER628, HEADER629))
    records = lines[0].lstrip("\ufeff").startswith((HEADER624, HEADER625, HEADER626, HEADER627, HEADER628, HEADER629))
    next626 = next627 or lines[0].lstrip("\ufeff").startswith(HEADER626)
    if records:
        for row in RR_ROWS:
            rows[row.split()[0]] = row.split()
    if next626:
        for row in RN_ROWS:
            rows[row.split()[0]] = row.split()
        for i in range(1, 9):
            names = [f"rnOth{i}{field}" for field in ("Len", "Hash", "Ptr", "PtrZ", "Srv", "SrvZ")]
            rows[names[0]] = names
    if next627:
        for row in MUX627_ROWS:
            rows[row.split()[0]] = row.split()
    if next628:
        for row in MUX628_ROWS:
            rows[row.split()[0]] = row.split()
    if precise:
        for row in REPLY_ROWS + (OBS_ROWS if observe else ()):
            rows[row.split()[0]] = row.split()
    if single or source_test:
        rows["mac2State"] = ["mac2State", "mac4State", "macRelation"]
    fields = {name for names in rows.values() for name in names}
    unsupported_syn = {"ncmSynAny", "ncmFirstSynMs", "ncmFirstSynPort", "ncmFirstSynLocal"} - fields
    result = {}
    for line in lines:
        pairs = [token.partition("=") for token in line.split() if "=" in token]
        if any(name in unsupported_syn for name, _, _ in pairs):
            return {}
        if not any(name in fields for name, _, _ in pairs):
            continue
        names = [name for name, _, _ in pairs]
        if (names != rows.get(names[0]) or names[0] in result
                or len(names) != len(line.split()) or not line.startswith(names[0] + "=")):
            return {}
        for name, _, raw in pairs:
            if (not raw.isascii() or not raw.isdecimal() or len(raw) > 10
                    or int(raw) > 0xffffffff):
                return {}
            result[name] = int(raw)
    if fields - {"selectedMode"} - result.keys():
        return {}
    if next628:
        # These versions only listen for mDNS. Both counters are transmit counts.
        if result["ncmMdnsAnnounce"] or result["ncmMdnsReply"]:
            return {}
        if not result["ncmOpen"]:
            # Until stage 6, only setup, elapsed time and cleanup can be recorded.
            # The later outer rxIF observations are separate from this data.
            setup = {"selectedMode", "ncmMode", "ncmUif", "ncmCtrlIf", "ncmDataIf",
                     "ncmMacCtrlIf", "ncmMacRead", "ncmIdMatch", "mac2State", "mac4State",
                     "macRelation", "ncmStage", "ncmMs", "ncmErr", "ncmRestore"}
            if any(value and name not in setup for name, value in result.items()):
                return {}
    if observe:
        if (result["ncmMdns"] > result["ncmFrames"]
                or sum(result[k] for k in OBS_ROWS[0].split()) + result["ncmMdnsQuery"] != result["ncmMdns"]
                or max(result[k] for k in OBS_ROWS[1].split()) > result["mdExternal"]):
            return {}
    if records:
        r = result
        service = r["rrPtr"] + r["rrSrv"]
        address = r["rrA"] + r["rrAAAA"]
        total = address + service + r["rrTxt"] + r["rrOther"]
        occupied = r["mdExternal"] - r["rrEmpty"]
        if (not 0 <= r["rrAddressOnly"] <= min(address, occupied)
                or not occupied <= total <= 128 * occupied
                or not occupied - r["rrAddressOnly"] <= total - address <= 128 * (occupied - r["rrAddressOnly"])
                or r["rrZeroService"] > min(service, r["rrZero"])
                or r["rrZero"] - r["rrZeroService"] > total - service
                or sum(r[k] for k in OBS_ROWS[1].split()) > service - r["rrZeroService"]):
            return {}
        if next626:
            def rn_values(prefix):
                return [r[prefix + name] for name in RN_CLASSES]
            ptr, ptrz = rn_values("rnPtr"), rn_values("rnPtrZ")
            srv, srvz = rn_values("rnSrv"), rn_values("rnSrvZ")
            if (sum(ptr) + sum(ptrz) != r["rrPtr"]
                    or sum(srv) + sum(srvz) != r["rrSrv"]
                    or sum(ptrz) + sum(srvz) != r["rrZeroService"]):
                return {}
            slots = []
            for i in range(1, 9):
                slot = tuple(r[f"rnOth{i}{field}"]
                             for field in ("Len", "Hash", "Ptr", "PtrZ", "Srv", "SrvZ"))
                occupied = any(slot[2:])
                if (occupied and not 1 <= slot[0] <= 255) or (not occupied and any(slot[:2])):
                    return {}
                slots.append(slot)
            used = [slot for slot in slots if any(slot[2:])]
            if (slots[:len(used)] != used or r["rnOtherNames"] != len(used)
                    or (r["rnOtherMiss"] and len(used) != 8)
                    or len({slot[:2] for slot in used}) != len(used)):
                return {}
            other = (ptr[5] + ptrz[5] + srv[5] + srvz[5])
            if sum(sum(slot[2:]) for slot in used) + r["rnOtherMiss"] != other:
                return {}
    if next627:
        r = result
        if (r["ncmStartCount"] > 3 or r["ncmStartRetry"] > 2
                or (next628 and (r["ncmStartCount"] > 2 or r["ncmStartRetry"] > 1))
                or (r["ncmStartCount"] == 0 and (r["ncmStartRetry"] or r["ncmFirstStartMs"]))
                or (r["ncmStartCount"] and r["ncmStartCount"] != r["ncmStartRetry"] + 1)
                or (not next628 and r["ncmStartCount"] and r["ncmLinkReadyMs"] > r["ncmFirstStartMs"])
                or max(r["ncmLinkReadyMs"], r["ncmFirstStartMs"], r["ncmFirstNsMs"],
                       r["ncmFirstPeerNaMs"], r["ncmFirstSynMs"], r["ncmFirstDataMs"],
                       r["ncmFirstInfoMs"], r["ncmFirstFrameMs"],
                       r["ncmFirstOutMs"]) > r["ncmMs"]
                or (not next628 and r["ncmLinkReadyMs"] and not r["ncmPeer"])
                or (next628 and r["ncmLinkReadyMs"] and not (r["ncmOutOk"] or r["ncmFrames"]))
                or (r["ncmFirstNsMs"] and not r["ncmNs"])
                or (r["ncmFirstPeerNaMs"] and not r["ncmPeerNa"])
                or (r["ncmFirstSynMs"] and not r["ncmSynAny"])
                or (r["ncmSynAny"] and not r["ncmFirstSynPort"])
                or r["ncmFirstSynPort"] > 65535
                or (not r["ncmSynAny"] and r["ncmFirstSynPort"])
                or not r["ncmSyn"] <= r["ncmSynAny"] <= r["ncmSyn"] + r["ncmTcpOther"]
                or bool(r["ncmFirstDataMs"]) != bool(r["ncmTcpData"])
                or bool(r["ncmFirstInfoMs"]) != bool(r["ncmRtspInfo"])
                or r["ncmMuxCount"] > 16
                or (r["ncmMuxCount"] < 16 and r["ncmMuxOverflow"])):
            return {}
        mux_count = 0
        for line in lines:
            parts = line.split()
            if not parts or not parts[0].startswith("ncmMuxMsg"):
                continue
            if (mux_count >= r["ncmMuxCount"] or parts[0] != f"ncmMuxMsg{mux_count}"
                    or len(parts) != 3 or not parts[1].startswith("kind=")
                    or not parts[2].startswith("len=")):
                return {}
            k, ln = parts[1][5:], parts[2][4:]
            if (not k.isascii() or not k.isdecimal() or len(k) > 10
                    or not ln.isascii() or not ln.isdecimal() or len(ln) > 10):
                return {}
            kind, length = int(k), int(ln)
            if kind > 0xffff or not 6 <= length <= 512:
                return {}
            r[f"ncmMuxMsg{mux_count}Kind"] = kind
            r[f"ncmMuxMsg{mux_count}Len"] = length
            mux_count += 1
        if mux_count != r["ncmMuxCount"]:
            return {}
        if next628:
            if (r["ncmFirstSynLocal"] > 2
                    or (r["ncmSynAny"] == 0) != (r["ncmFirstSynLocal"] == 0)
                    or (r["ncmSynAny"] and r["ncmFirstSynLocal"] not in (1, 2))
                    or bool(r["ncmStartAgainMs"]) != bool(r["ncmStartRetry"])
                    or (r["ncmStartAgainMs"] > r["ncmMs"])
                    or (r["ncmDhcp6"] + r["ncmRs"] + r["ncmRa"] + r["ncmMld"] > r["ncmFrames"])):
                return {}
        # A non-target first SYN consumes at least one slot outside ncmSyn.
        # The converse need not hold: tcpOther also includes rejected flags.
        if (r["ncmSynAny"] == r["ncmSyn"]
                and _first_syn_destination(r) in ("other-address", "local-other-port")):
            return {}
    mode = result["ncmMode"]
    stage = result["ncmStage"]
    if mode not in (1, 2) or result.get("selectedMode", mode) != mode:
        return {}
    # 6.17 holds UIF constant and varies the path; 6.18 does the reverse.
    if precise:
        r = result
        if (mode != 1 or r["ncmProbeSent"] > 2
                or max(r["nsOk"], r["echoOk"]) > r["ncmProbeSent"]
                or r["nsOk"] + r["echoOk"] > r["ncmOutOk"]
                or r["naSeen"] + r["echoSeen"] > r["ncmFrames"]
                or max(r["peerIpChanges"], r["peerMacChanges"]) > max(0, r["ncmFrames"]-1)
                or r["ncmPeerNa"] > min(r["naSeen"], r["nsOk"])
                or r["ncmEchoReply"] > min(r["echoSeen"], r["echoOk"])
                or (r["naMs"] and not r["ncmPeerNa"]) or r["naMs"] >= 1000
                or (r["echoMs"] and not r["ncmEchoReply"])
                or max(r["naMs"], r["echoMs"]) > r["ncmMs"]):
            return {}
    source = 2
    if source_test:
        a, b, relation = result["mac2State"], result["mac4State"], result["macRelation"]
        if result.get("selectedMode") != mode or max(a, b) > 4:
            return {}
        if relation not in ((1, 2) if a == b == 4 else (0,)):
            return {}
        source = 2 * mode if relation == 2 else 0
        if result["ncmMacRead"] != int(bool(source)):
            return {}
        if not source and (stage != 1 or result["ncmErr"] != 15 or result["startResult"]
                           or result["ncmInTry"] or result["ncmOutTry"] or result["ncmRestore"]):
            return {}
        expected = (3, 2, 3) if next628 else (3, 4, 5)
    elif single:
        a, b, relation = result["mac2State"], result["mac4State"], result["macRelation"]
        if (mode != 1 or result.get("selectedMode") != 1 or max(a, b) > 4
                or result["ncmMacRead"] != int(a == 4)
                or relation not in ((1, 2) if a == b == 4 else (0,))):
            return {}
        expected = (3, 2, 3) if next628 else (3, 4, 5)
    elif lines[0].lstrip("\ufeff").startswith(HEADER618):
        if "selectedMode" not in result:
            return {}
        expected = (3 if mode == 1 else 5, 4, 5)
    else:
        expected = (3, 2 * mode, 2 * mode + 1)
    if ((result["ncmUif"], result["ncmCtrlIf"], result["ncmDataIf"]) != expected
            or result["ncmMacCtrlIf"] != source
            or stage not in range(1, 7) or result["ncmOpen"] != (stage == 6)
            or result["ncmMacRead"] > 1 or result["ncmIdMatch"] > 1
            or result["ncmRestore"] > 2 or result["ncmStartRetry"] > 2
            or result["ncmInTimeout"] + result["ncmBlocks"] > result["ncmInTry"]
            or result["ncmOutTimeout"] + result["ncmOutOk"] > result["ncmOutTry"]
            or (result["ncmFirstOutMs"] and not result["ncmOutOk"])
            or (result["ncmFirstFrameMs"] and not result["ncmFrames"])
            or (result["ncmFrames"] and not result["ncmBlocks"])
            or result["ncmSyn"] + result["ncmTcpOther"] > result["ncmFrames"]
            or result["ncmTcpSynAck"] > min(result["ncmSyn"], result["ncmOutOk"])
            or result["ncmTcpEstablished"] > result["ncmTcpSynAck"]
            or (result["ncmRtspInfo"] and not result["ncmTcpEstablished"])):
        return {}
    return result


def _assess637(lines, row, start, avail, next640=False, next642=False, next645=False, next646=False, next647=False, next648=False, next649=False, next651=False, next652=False, next653=False, next654=False, next655=False, next656=False, next657=False, next658=False, next660=False, next661=False, next662=False, next663=False, next667=False, next668=False):
    """Classify transport evidence only after the common control and cleanup checks."""
    missing = "POST_AUTH_NCM_INCOMPLETE"
    base_fields = "lwMac lwSyn7000 lwStage lwAccepted lwBytes lwClosed lwErrors lwRxBlocks lwStartRetry lwErr lwMs".split()
    diag_fields = ("lwRxPad lwRxMulti lwMaxFrame lwTail lwTailNZ lwFeedErr lwTx").split()
    tail_fields = ("lwTailSamples lwTailZero lwTailPrint lwTailNonAscii lwTailRunZero").split()
    frame_fields = ("lwFrIPv6 lwFrUDP lwFrTCP lwFrICMP6 lwFrOther lwFrNonIP "
                    "lwFrMDNS lwFrMLD lwFrNS lwFrNA lwFrRA lwFrRS").split()
    md_fields = ("lwMdQuery lwMdReply lwMdQAirplay lwMdQRaop lwMdQSvc lwMdQOther lwMdOther").split()
    md_other_fields = ("lwMdOLabLen lwMdOLabCnt lwMdOUnderscore lwMdOAlpha lwMdOOtherChar").split()
    nh_fields = ("lwFrOtherNHHop lwFrOtherNHOpt lwFrOtherNHFrag lwFrOtherNHOther lwFrOtherNHLast").split()
    ext_fields = ("lwFrExtWalked lwFrExtUDP lwFrExtTCP lwFrExtICMP6 lwFrExtOther lwFrExtBad").split()
    svcname_fields = ("lwMdQCompanion lwMdQCtrl lwMdQCarplay lwMdQRemoted lwMdQMobdev").split()
    cl_fields = ("lwClQuery lwClReply").split()
    ns639_fields = ("lwPhoneSeen lwNsSent lwNaMatch").split()
    tcp638_fields = ("lwQueued lwSubmitted lwFull lwShortWrite lwWriteError lwCancelled "
                     "lwNonFirst lwFragHead lwUnclassified lwOtherAddr lwOtherPort "
                     "lwSaFull lwNsFull lwNaFull").split()
    data = row("lwMac")
    start_row = row("startResult") if next640 else {}
    for key in ("lwRxPad", "lwTailSamples", "lwFrIPv6", "lwFrMDNS", "lwMdQuery", "lwMdOLabLen", "lwFrOtherNHHop", "lwFrExtWalked", "lwMdQCompanion", "lwClQuery", "lwQueued", "lwNonFirst", "lwSaFull", "lwPhoneSeen"):
        diag = row(key)
        if diag:
            if set(data) & set(diag):
                return missing
            data = {**data, **diag}
    if next640:
        for key in TIMING640_TRIGGERS:
            extra = row(key)
            if extra:
                if set(data) & set(extra):
                    return missing
                data = {**data, **extra}
    if next645:
        s645 = row("lwS645Armed")
        if s645:
            if set(data) & set(s645):
                return missing
            data = {**data, **s645}
    if next646:
        n646 = row("lwN646InTry")
        if n646:
            if set(data) & set(n646):
                return missing
            data = {**data, **n646}
    if next647:
        n647 = row("lwN647FirstEth")
        if n647:
            if set(data) & set(n647):
                return missing
            data = {**data, **n647}
    if next648:
        n648 = row("lwN648LastRxMs")
        if n648:
            if set(data) & set(n648):
                return missing
            data = {**data, **n648}
    if next649:
        n649 = row("lwN649ReqCount")
        if n649:
            if set(data) & set(n649):
                return missing
            data = {**data, **n649}
    if next651:
        n651 = row("lwN651M1Method")
        if n651:
            if set(data) & set(n651):
                return missing
            data = {**data, **n651}
    if next652:
        n652 = first652.collect(lines, row)
        if n652 is None or set(data) & set(n652):
            return missing
        data.update(n652)
    if next653:
        n653 = delivery653.collect(lines, row)
        if n653 is None or set(data) & set(n653):
            return missing
        data.update(n653)
    if next654:
        n654 = events654.collect(lines, row)
        if n654 is None or set(data) & set(n654):
            return missing
        data.update(n654)
    if next655:
        n655 = verify655.collect(lines, row)
        if n655 is None or set(data) & set(n655):
            return missing
        data.update(n655)
    if next656:
        n656 = postm4_656.collect(lines, row)
        if n656 is None or set(data) & set(n656):
            return missing
        data.update(n656)
    if next657:
        n657 = postm4_657.collect(lines, row)
        if n657 is None or set(data) & set(n657):
            return missing
        data.update(n657)
    if next658:
        n658 = postm4_658.collect(lines, row)
        if n658 is None or set(data) & set(n658):
            return missing
        data.update(n658)
    if next660:
        n660 = link660.collect(lines, row)
        if n660 is None or set(data) & set(n660):
            return missing
        data.update(n660)
    if next661:
        n661 = link661.collect(lines, row)
        if n661 is None or set(data) & set(n661):
            return missing
        data.update(n661)
    if next662:
        n662 = link662.collect(lines, row)
        if n662 is None or set(data) & set(n662):
            return missing
        data.update(n662)
    if next663:
        n663 = link663.collect(lines, row)
        if n663 is None or set(data) & set(n663):
            return missing
        data.update(n663)
    if next667:
        n667 = postm4_667.collect(lines, row)
        if n667 is None or set(data) & set(n667):
            return missing
        data.update(n667)
    seen = [tok.split('=',1)[0] for line in lines for tok in line.split() if tok.startswith('lw') and '=' in tok]
    allowed = (set(base_fields), set(base_fields) | set(diag_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields) | set(ext_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields) | set(ext_fields) | set(svcname_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields) | set(ext_fields) | set(svcname_fields) | set(cl_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields) | set(ext_fields) | set(svcname_fields) | set(cl_fields) | set(tcp638_fields),
               set(base_fields) | set(diag_fields) | set(tail_fields) | set(frame_fields) | set(md_fields) | set(md_other_fields) | set(nh_fields) | set(ext_fields) | set(svcname_fields) | set(cl_fields) | set(tcp638_fields) | set(ns639_fields))
    expected = set(allowed[-1])
    if next640:
        expected |= set(TIMING640_FIELDS)
        if next645:
            expected |= set(SCHED645_FIELDS)
        if next646:
            expected |= set(NCM646_FIELDS)
        if next647:
            expected |= set(NCM647_FIELDS)
        if next648:
            expected |= set(NCM648_FIELDS)
        if next649:
            expected |= set(NCM649_FIELDS)
        if next651:
            expected |= set(NCM651_FIELDS)
        if next652:
            expected |= set(first652.FIELDS)
        if next653:
            expected |= set(delivery653.FIELDS)
        if next654:
            expected |= set(events654.FIELDS)
        if next655:
            expected |= set(verify655.FIELDS)
        if next656:
            expected |= set(postm4_656.FIELDS)
        if next657:
            expected |= set(postm4_657.FIELDS)
        if next658:
            expected |= set(postm4_658.FIELDS)
        if next660:
            expected |= set(link660.FIELDS)
        if next661:
            expected |= set(link661.FIELDS)
        if next662:
            expected |= set(link662.FIELDS)
        if next663:
            expected |= set(link663.FIELDS)
        if next667:
            expected |= set(postm4_667.FIELDS)
        if set(data) != expected:
            return missing
    elif set(data) not in allowed:
        return missing
    if sorted(seen) != sorted(data):
        return missing
    if any(not v.isascii() or not v.isdecimal() or len(v)>10 or int(v)>0xffffffff for v in data.values()):
        return missing
    d = {k:int(v) for k,v in data.items()}
    if next662 and not link662.consistent(d):
        return missing
    if lines[0].startswith((HEADER666, HEADER667, HEADER668)) and not link666.consistent(lines):
        return missing
    if next667 and not postm4_667.consistent(d):
        return missing
    if next668 and not link668.consistent(lines):
        return missing
    if next663 and not link663.consistent(d):
        return missing
    if next661 and not link661.consistent(d):
        return missing
    if next660 and not link660.consistent(d):
        return missing
    if next658 and not postm4_658.consistent(d):
        return missing
    if next657 and not postm4_657.consistent(d):
        return missing
    if next656 and not postm4_656.consistent(d):
        return missing
    if next655 and not verify655.consistent(d):
        return missing
    if next654 and not events654.consistent(d):
        return missing
    if next653 and not delivery653.consistent(d):
        return missing
    if next652 and not first652.consistent(d):
        return missing
    if next640:
        tf = d['lwTFlags']
        if tf > 0x7ffff or d['lwTReady'] > 15:
            return missing
        if d['lwTPoll'] != d['lwTPollMsg'] + d['lwTPollTimeout'] + d['lwTPollError']:
            return missing
        if d['lwTPollStored'] != min(d['lwTPollMsg'], 4):
            return missing
        if d['lwTPollMore'] != d['lwTPollMsg'] - d['lwTPollStored']:
            return missing
        try:
            start_count = int(start_row["startSeqCount"])
        except (KeyError, ValueError):
            return missing
        if not start_row["startSeqCount"].isascii() or not start_row["startSeqCount"].isdecimal():
            return missing
        if start_count != d['lwTPollStored']:
            return missing
        if bool(tf & (1 << 5)) != bool(d['lwTInSubmits']):
            return missing
        if bool(tf & (1 << 12)) != bool(d['lwSyn7000']):
            return missing
        if bool(tf & (1 << 13)) != bool(d['lwSaFull']):
            return missing
        if bool(tf & (1 << 14)) != bool(d['lwAccepted']):
            return missing
        if bool(tf & (1 << 15)) != bool(d['lwBytes']):
            return missing
        if bool(tf & (1 << 16)) != bool(d['lwClosed']):
            return missing
        if bool(tf & (1 << 4)) != bool(d['lwTPumpCalls']):
            return missing
        if (tf & (1 << 1)) and d['lwTReady'] != 15:
            return "HOST640_ENDPOINT_MISMATCH"
        if d['lwRxBlocks'] and not d['lwTInSubmits']:
            return missing
    if start in (2,3):
        return "POST_AUTH_START_FAILED"
    if d['lwErr'] or d['lwErrors']:
        return "POST_AUTH_NCM_ERROR"
    if start == 0 and not any(d.values()) and avail == 1:
        return "POST_AUTH_CARPLAY_AVAILABLE"
    if (start != 1 or avail != 1 or d['lwMac'] != 1 or d['lwStage'] != 5
            or not d['lwMs'] or d['lwStartRetry'] > (3 if next642 else 2) or d['lwClosed'] > d['lwAccepted']
            or d['lwAccepted'] > d['lwSyn7000'] or (d['lwSyn7000'] and not d['lwRxBlocks'])
            or (d['lwBytes'] and not d['lwAccepted'])):
        return missing
    if d['lwBytes']:
        return "HOST637_TCP_DATA"
    if d['lwAccepted']:
        return "HOST637_TCP_ESTABLISHED"
    if d['lwSyn7000']:
        return "HOST637_SYN_SEEN"
    return "HOST637_NO_SYN"


def assess(text):
    return _assess(text, details673=False)


def _assess(text, *, details673):
    clean_text = text.lstrip("\ufeff")
    if any(marker in clean_text for marker in FORBIDDEN):
        return "LEAK"
    lines = clean_text.strip().splitlines()
    if lines and lines[0].startswith(report697.PREFIX):
        return report697.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report696.PREFIX):
        return report696.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report695.PREFIX):
        return report695.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report694.PREFIX):
        return report694.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report693.PREFIX):
        return report693.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report692.PREFIX):
        return report692.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report691.PREFIX):
        return report691.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report690.PREFIX):
        return report690.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report689.PREFIX):
        return report689.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report688.PREFIX):
        return report688.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith(("lwN688", "lwA688")) for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report687.PREFIX):
        return report687.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith(("lwN687", "lwA687")) for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report686.PREFIX):
        return report686.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report685.PREFIX):
        return report685.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report684.PREFIX):
        return report684.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith(("lwN684", "lwA684")) for line in lines):
        return "MIXED_REPORT"
    if lines and any(line.lstrip().startswith(("lwN684", "lwA684")) for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report683.PREFIX):
        return report683.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith(("lwN683", "lwA683")) for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report682.PREFIX):
        return report682.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith("lwN682") for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report681.PREFIX):
        return report681.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith(("lwI681", "T681=", "A681=", "N681=", "localUsbCount=")) for line in lines):
        return "MIXED_REPORT"
    if lines and (lines[0].startswith(report676.PREFIX) or lines[0].startswith(report676.PREFIX677) or lines[0].startswith(report676.PREFIX678) or lines[0].startswith(report676.PREFIX679) or lines[0].startswith(report676.PREFIX680)):
        return report676.summary(lines, LAB_FIELDS, details=details673)
    if lines and lines[0].startswith(report675.PREFIX):
        return report675.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith("lwT675") for line in lines):
        return "MIXED_REPORT"
    if lines and lines[0].startswith(report674.PREFIX):
        return report674.summary(lines, LAB_FIELDS, details=details673)
    if lines and any(line.lstrip().startswith("lwS674") for line in lines):
        return "MIXED_REPORT"
    # The full-duplex 6.73 trace has different timing and may exhaust its legacy poll table.
    # Do not treat it as a mixed 6.68 report, or weaken any earlier version's validation.
    if lines and lines[0].startswith(report673.PREFIX):
        return report673.summary(lines, LAB_FIELDS, details=details673)
    next668 = bool(lines and lines[0].startswith(HEADER668))
    next667 = next668 or bool(lines and lines[0].startswith(HEADER667))
    next663 = next667 or bool(lines and lines[0].startswith((HEADER663, HEADER664, HEADER665, HEADER666)))
    if lines and not lines[0].startswith((HEADER666, HEADER667, HEADER668)) and any(
            line.lstrip().startswith(("trace666", "P66 ", "S66 ")) for line in lines):
        return "MIXED_REPORT"
    if lines and not lines[0].startswith((HEADER667, HEADER668)) and any(
            line.lstrip().startswith("lwN667") for line in lines):
        return "MIXED_REPORT"
    if lines and not lines[0].startswith(HEADER668) and any(
            line.lstrip().startswith(("trace668", "A68 ", "N68 ")) for line in lines):
        return "MIXED_REPORT"
    next662 = next663 or bool(lines and lines[0].startswith(HEADER662))
    next661 = next662 or bool(lines and lines[0].startswith(HEADER661))
    next660 = next661 or bool(lines and lines[0].startswith(HEADER660))
    next659 = next660 or bool(lines and lines[0].startswith(HEADER659))
    next658 = next659 or bool(lines and lines[0].startswith(HEADER658))
    next657 = next658 or bool(lines and lines[0].startswith(HEADER657))
    next656 = next657 or bool(lines and lines[0].startswith(HEADER656))
    next655 = next656 or bool(lines and lines[0].startswith(HEADER655))
    next654 = next655 or bool(lines and lines[0].startswith(HEADER654))
    next653 = next654 or bool(lines and lines[0].startswith(HEADER653))
    next652 = next653 or bool(lines and lines[0].startswith(HEADER652))
    next651 = next652 or bool(lines and lines[0].startswith(HEADER651))
    next650 = next651 or bool(lines and lines[0].startswith(HEADER650))
    next649 = next650 or bool(lines and lines[0].startswith(HEADER649))
    next648 = next649 or bool(lines and lines[0].startswith(HEADER648))
    next647 = next648 or bool(lines and lines[0].startswith(HEADER647))
    next646 = next647 or bool(lines and lines[0].startswith(HEADER646))
    next645 = next646 or bool(lines and lines[0].startswith(HEADER645))
    next644 = next645 or bool(lines and lines[0].startswith(HEADER644))
    next642 = next644 or bool(lines and lines[0].startswith((HEADER642, HEADER643)))
    next640 = next644 or bool(lines and lines[0].startswith((HEADER640, HEADER641, HEADER642, HEADER643)))
    next637 = next640 or bool(lines and lines[0].startswith((HEADER637, HEADER638, HEADER639)))
    if lines and lines[0].startswith("CEProbe 6.36 / "):
        return host636_check.evaluate(lines)[0]
    if lines and lines[0].startswith("CEProbe 6.35 / "):
        return host635_check.evaluate(lines)[0]
    if lines and lines[0].startswith("CEProbe 6.34 / "):
        return host634_check.evaluate(lines)[0]
    if lines and lines[0].startswith(HEADER631):
        return cdc31_check.evaluate(clean_text)[0]
    if lines and lines[0].startswith("CEProbe 6.30 / "):
        return passive630.evaluate(lines)[0]
    next617 = bool(lines and lines[0].startswith(NCM_HEADERS))
    next629 = bool(lines and lines[0].startswith(HEADER629))
    next628 = next629 or bool(lines and lines[0].startswith(HEADER628))
    next627 = next628 or bool(lines and lines[0].startswith(HEADER627))
    next626 = next627 or bool(lines and lines[0].startswith(HEADER626))
    next625 = next637 or next626 or bool(lines and lines[0].startswith(HEADER625))
    next616 = next617 or bool(lines and lines[0].startswith("CEProbe 6.16 / "))
    next615 = next616 or bool(lines and lines[0].startswith("CEProbe 6.15 / "))
    next614 = next615 or bool(lines and lines[0].startswith("CEProbe 6.14 / "))
    next613 = next614 or bool(lines and lines[0].startswith("CEProbe 6.13 / "))
    next612 = next613 or bool(lines and lines[0].startswith("CEProbe 6.12 / "))
    next611 = next612 or bool(lines and lines[0].startswith("CEProbe 6.11 / "))
    next610 = next611 or bool(lines and lines[0].startswith("CEProbe 6.10 / "))
    next69 = next610 or bool(lines and lines[0].startswith("CEProbe 6.9 / "))
    next68 = next69 or bool(lines and lines[0].startswith("CEProbe 6.8 / "))
    next67 = next68 or bool(lines and lines[0].startswith("CEProbe 6.7 / "))
    next66 = next67 or bool(lines and lines[0].startswith("CEProbe 6.6 / "))
    next65 = next66 or bool(lines and lines[0].startswith("CEProbe 6.5 / "))
    next64 = next65 or bool(lines and lines[0].startswith("CEProbe 6.4 / "))
    next63 = next64 or bool(lines and lines[0].startswith("CEProbe 6.3 / "))
    next62 = next63 or bool(lines and lines[0].startswith("CEProbe 6.2 / "))
    next61 = next62 or bool(lines and lines[0].startswith("CEProbe 6.1 / "))
    next60 = next61 or bool(lines and lines[0].startswith("CEProbe 6.0 / "))
    v1auth = bool(lines and lines[0].startswith("CEProbe 5.9 / "))
    control1 = bool(lines and lines[0].startswith("CEProbe 5.8 / "))
    mfi=bool(lines and lines[0].startswith("CEProbe 5.5 / "))
    power=bool(lines and lines[0].startswith("CEProbe 5.7 / "))
    caps=power or bool(lines and lines[0].startswith("CEProbe 5.6 / "))
    post=next60 or v1auth or control1 or caps or mfi or bool(lines and lines[0].startswith("CEProbe 5.4 / "))
    init=post or bool(lines and lines[0].startswith("CEProbe 5.3 / "))
    desc=init or bool(lines and lines[0].startswith("CEProbe 5.2 / "))
    ident=desc or bool(lines and lines[0].startswith("CEProbe 5.1 / "))
    csm=ident or bool(lines and lines[0].startswith("CEProbe 5.0 / "))
    sync=csm or bool(lines and lines[0].startswith("CEProbe 4.9 / "))
    service=sync or bool(lines and lines[0].startswith("CEProbe 4.8 / "))
    kit=service or bool(lines and lines[0].startswith("CEProbe 4.7 / "))
    if not kit and (not lines or not lines[0].startswith("CEProbe 4.6 / ")):
        return "WRONG_VERSION"
    if (lines[-1] != "[END]" or sum(s.strip() == "[END]" for s in lines) != 1
            or sum(s.lstrip().startswith("CEProbe ") for s in lines) != 1):
        return "INCOMPLETE"
    keys = {token.partition("=")[0] for line in lines for token in line.split() if "=" in token}
    if keys & LAB_FIELDS:
        return "MIXED_REPORT"

    def row(key):
        prefix = key + (" " if "=" in key else "=")
        found = [s for s in lines if s.lstrip().startswith(prefix)]
        if len(found) != 1 or not found[0].startswith(prefix):
            return {}
        parts = found[0].split()
        pairs = [v.split("=", 1) for v in parts if "=" in v]
        data = dict(pairs)
        if len(pairs) != len(data):
            return {}
        if control1 and key in OBSERVER_FIELDS:
            if (data.keys() != OBSERVER_FIELDS[key] or len(data) != len(parts)
                    or any(not v.isascii() or not v.isdecimal() or len(v) > 10
                           or int(v) > 0xffffffff for v in data.values())):
                return {}
        return data

    def matches(key, **expected):
        data = row(key)
        return all(data.get(k) == str(v) for k, v in expected.items())

    if not matches("RuleAbsent", RuleAbsent=1, cleanupCode=0) or not matches(
        "dllRemoved", dllRemoved=1
    ):
        return "CLEANUP"

    prep = row("prep46")
    if (
        not prep
        or prep.get("prep46") != "1"
        or prep.get("rootBits") != "2048"
        or prep.get("provErr") != "0"
    ):
        if row("wipe46").get("preWiped") != "1":
            return "WIPE"
        return "KEYGEN"
    for field in ("rootDer", "hostDer"):
        val = prep.get(field, "")
        if not val.isascii() or not val.isdecimal() or len(val) > 4 or not 100 <= int(val) <= 1024:
            return "KEYGEN"

    if row("scan").get("ioCleanup", "0") != "0" or row("nextCallback").get(
        "nextCleanup", "0"
    ) != "0":
        return "CLEANUP"
    if not matches("nextCallback", nextCleanup=0) or not matches("scan", ioCleanup=0):
        return "CLEANUP"
    rx_a_key, rx_b_key = ("rxIF=4", "rxIF=6") if next644 else ("rxIF=3", "rxIF=5")
    ntb_a_key, ntb_b_key = ("ntbIF=3", "ntbIF=5") if next644 else ("ntbIF=2", "ntbIF=4")
    want_active = 6 if next644 else 5
    rx3 = row(rx_a_key)
    rx5 = row(rx_b_key)
    if not rx3 or not rx5 or (not kit and rx5.get("opened") != "0"):
        return "CLEANUP"
    if kit and rx5.get("opened")=="1" and not matches(rx_b_key,restore=1,after=0):
        return "CLEANUP"
    if rx3.get("opened") == "1" and not matches(rx_a_key, restore=1, after=0):
        return "CLEANUP"

    if control1 and (row("idResult") != IDLE_IDENT_58 or "authResult" in keys):
        return "IDENT_INCOMPLETE"

    if not matches("Finish", Finish="secondCallback", armed=1):
        # Only label an intentional early exit if a complete first scan
        # and the absence of a mode request are both recorded (DP01).
        if (matches("Finish", Finish="callback", armed=1)
                and matches("firstSeen", firstSeen=1, secondSeen=0)
                and matches("stopSource", stopSource="none", firstStop=0, secondStop=0)
                and matches("configs", configs=4, active=3)
                and matches("scan", scan=1, op=3, bytes=4, usbError=0, osError=0)
                and matches("prefStage", prefStage=0, wrote5=0)
                and matches("transition", transition=0, requestCode=0, bytes=0)
                and matches("nextCallback", nextCallback=0, nextScan=0)
                and matches("pair46", pair46=0, attempts=0)
                and matches("wipe46", wipe46=1, preWiped=1, muxConns=0)
                and (not ident or matches("idResult", idResult=0, sent=0, tx=0))):
            return "MODE_NOT_REQUESTED"
        return "NO_SECOND_CALLBACK"
    if not matches("stopSource", stopSource="none", firstStop=0, secondStop=0):
        return "STOPPED"

    if not matches("nextCallback", nextCallback=1, nextStatus=1, nextActive=want_active, nextScan=1):
        return "CONFIG"
    if (matches("nextCallback", nextOp=3, nextUsbError=0, nextOsError=0)
            and matches(ntb_a_key, result=1, bytes=28, usbError=0, osError=0)
            and matches(ntb_b_key, result=1, bytes=28, usbError=0, osError=0)
            and matches(rx_a_key, result=0, stage=0, opened=0)
            and matches(rx_b_key, result=0, stage=0, opened=0)
            and matches("pair46", pair46=0, attempts=0)
            and matches("wipe46", wipe46=1, preWiped=1, muxConns=0)
            and (not ident or matches("idResult", idResult=0, sent=0, tx=0))):
        return "POST_MODE_NOT_MATCHED"
    for stage, key, expected in [
        ("NCM", rx_a_key, dict(before=0, active=1, opened=1)),
        ("MUX", "muxResult", dict(muxResult=1, muxStage=5, major=2, minor=0, tx=20, rx=20)),
        ("LINK", "linkResult", dict(linkResult=1, stage=5, io=0, flags=18)),
    ]:
        if not matches(key, **expected):
            return stage

    pair = row("pair46")
    res = pair.get("pair46", "")
    if res == "6":
        return "PAIR_DENIED"
    if res == "7":
        return "PAIR_LOCKED"
    if res == "8":
        return "PAIR_PENDING_TIMEOUT"
    if res == "10":
        return "PAIR_REMOTE_ERROR"
    if res == "5":
        return "DEV_PUBKEY" if pair.get("devBits") != "2048" else "CERT_SIGN"
    if res == "11":
        return "START_SESSION"
    if res in ("12", "13"):
        return "TLS_HANDSHAKE"
    if kit and res=="16": return "KIT_IO"
    if res == "14":
        return "TLS_QUERY"
    if res == "15":
        return "STOP_SESSION"
    if res != "1":
        return "PAIR_FAILED"

    if pair.get("preValid") != "1" or pair.get("devFmt") not in ("1", "2") or pair.get("devBits") != "2048":
        return "DEV_PUBKEY"
    dev_der = pair.get("devDer", "")
    if not dev_der.isdecimal() or not 100 <= int(dev_der) <= 1024:
        return "CERT_SIGN"

    tls = row("tls46")
    sess_len = tls.get("sessIdLen", "")
    enc_body = tls.get("encBody", "")
    if (
        tls.get("enableSsl") != "1"
        or not sess_len.isdecimal()
        or not 1 <= int(sess_len) <= 64
    ):
        return "START_SESSION"
    if (
        tls.get("tlsVer") != "771"
        or tls.get("tlsSuite") not in VALID_SUITES
        or tls.get("tlsErr") != "0"
        or tls.get("peerKey") != "1"
    ):
        return "TLS_HANDSHAKE"
    if (
        tls.get("encQuery") != "1"
        or not enc_body.isdecimal()
        or not 1 <= int(enc_body) <= 6652
    ):
        return "TLS_QUERY"
    if tls.get("stopSess") != "1" or tls.get("tlsClosed") != "1" or tls.get("tls46") != "1":
        return "STOP_SESSION"
    if not matches("queryResult", queryResult=1, stage=4, io=0, closed=1):
        return "STOP_SESSION"
    if not matches("wipe46", wipe46=1, dllWiped=1, preWiped=1):
        return "WIPE"
    if kit:
        meta=row("kitSent")
        count=meta.get("kitBytes","")
        code=meta.get("kitResult","")
        if (meta.get("kitSent")!="1" or not count.isascii() or not count.isdecimal() or
            len(count)>4 or not 1<=int(count)<=6652 or
            meta.get("kitSSL") not in (("0","1","2") if code=="1" else ("0",))):
            return "KIT_INCOMPLETE"
        if service:
            svc = row("svcResult")
            kind = svc.get("svcResult")
            if not matches("svcResult", svcResult=kind) or not kind:
                return "SERVICE_INCOMPLETE"
            if code != "1":
                if kind != "0" or not matches("svcResult", connected=0, peer=0, tlsClosed=0, closed=0):
                    return "SERVICE_INCOMPLETE"
            elif meta["kitSSL"] != "2":
                if not matches("svcResult", svcResult=2, connected=0, peer=0, tlsClosed=0, closed=0):
                    return "SERVICE_INCOMPLETE"
                return "SERVICE_SSL_SKIPPED"
            elif kind == "1":
                if (not matches("svcResult", connected=1, version=771, peer=1,
                                tlsClosed=1, closed=1, error=0, io=0)
                        or svc.get("suite") not in VALID_SUITES
                        or not matches(rx_a_key, restore=1, after=0)
                        or rx5.get("opened") not in ("0","1")):
                    return "SERVICE_INCOMPLETE"
                if sync:
                    data = row("synResult")
                    def number(name, maximum=65535):
                        raw = data.get(name, "")
                        if not raw.isascii() or not raw.isdecimal() or len(raw)>10:
                            return -1
                        value = int(raw)
                        # 6.17 validates NCM counters as unsigned 32-bit fields;
                        # legitimate counts can exceed the older 9-event cap.
                        if next617 and name.startswith("ncm"):
                            maximum = 0xffffffff
                        return value if value<=maximum else -1
                    result = number("synResult", 12)
                    if control1 and data.get("offered") != "1":
                        return "SYNC_INCOMPLETE"
                    if result != 1:
                        return {2:"SYNC_SEND", 3:"SYNC_TIMEOUT", 4:"SYNC_IO",
                                5:"SYNC_HEADER", 6:"SYNC_LENGTH", 7:"SYNC_CHECKSUM",
                                8:"SYNC_RESET", 9:"SYNC_SEQUENCE", 10:"SYNC_PARAMS",
                                11:"SYNC_ACK_SEND", 12:"SYNC_STOPPED"}.get(result,"SYNC_INCOMPLETE")
                    marker = number("marker",1)
                    sessions = number("sessions",255)
                    version = number("controlVer",255)
                    if (not matches("synResult",synResult=1,sent=1,valid=1,ack=1,io=0)
                            or min(marker,sessions,version,number("elapsedMs",0xffffffff))<0
                            or number("window",255)<1 or number("limit")<=10
                            or (version and not sessions)
                            or number("bytes",1030)<20+sessions*3+marker*6):
                        return "SYNC_INCOMPLETE"
                    if next60:
                        if version != 1:
                            return "POST_AUTH_SYNC_INCOMPLETE"
                        data = row("authResult")
                        if not data:
                            return "MFI_AUTH_INCOMPLETE"
                        code = number("authResult", 9)
                        if code != 1:
                            return {2:"MFI_AUTH_REJECTED",3:"MFI_CERT_ONLY",
                                    4:"MFI_AUTH_TIMEOUT",5:"MFI_AUTH_FORMAT",
                                    6:"MFI_AUTH_IO",7:"MFI_AUTH_STOPPED",
                                    8:"MFI_NO_IDENTITY",9:"MFI_SIGN_FAILED",
                                    0:"MFI_AUTH_NOT_RUN"}.get(code,"MFI_AUTH_INCOMPLETE")
                        cert,challenge,signature = number("cert",4096),number("challenge",128),number("signature",64)
                        turns,auth_io,auth_err = number("turns",8),number("authIo",9),number("authErr",9)
                        if (min(cert,challenge,signature,turns,auth_io,auth_err)<0
                                or cert<64 or challenge!=32 or signature!=64
                                or turns!=2 or auth_io or auth_err):
                            return "MFI_AUTH_INCOMPLETE"
                        data = row("postResult")
                        if not data:
                            return "POST_AUTH_INCOMPLETE"
                        post_code = number("postResult",5)
                        if post_code == 3:
                            return "POST_AUTH_OTHER_MESSAGE"
                        if post_code not in (1,2):
                            return "POST_AUTH_INCOMPLETE"
                        post_id = number("postIdResult",6)
                        if post_id != 1:
                            if next61 and post_id == 2:
                                # watch20 writes the rejection fields on the postResult line.
                                if "postRejectMask" not in data:
                                    data = row("postRejectMask")
                                if not data:
                                    return "POST_AUTH_IDENT_REJECTED"
                                mask = number("postRejectMask", 0x7fffffff)
                                if mask == (1 << 6):
                                    return "POST_AUTH_IDENT_REJECTED_FIELD6"
                                if mask == (1 << 7):
                                    return "POST_AUTH_IDENT_REJECTED_FIELD7"
                                if mask == (1 << 16) and number("postRejectOther") == 0:
                                    # The group is known; the offending subfield is not.
                                    return "POST_AUTH_IDENT_REJECTED_FIELD16"
                                return "POST_AUTH_IDENT_REJECTED"
                            return {2:"POST_AUTH_IDENT_REJECTED",4:"POST_AUTH_IDENT_TIMEOUT",
                                    5:"POST_AUTH_IDENT_OTHER",6:"POST_AUTH_IDENT_IO",
                                    0:"POST_AUTH_IDENT_NOT_SENT"}.get(post_id,"POST_AUTH_INCOMPLETE")
                        if number("postIdKind",0xffff) != 0x1D02:
                            return "POST_AUTH_INCOMPLETE"
                        if next62:
                            data = row("powerResult")
                            if not data:
                                return "POST_AUTH_POWER_INCOMPLETE"
                            power = number("powerResult",2)
                            subs = number("subSent",5)
                            sub_io = number("subIO",9)
                            avail = number("availWired",3)
                            if power != 1 or subs != 5 or sub_io != 0:
                                return "POST_AUTH_POWER_INCOMPLETE"
                            if next63:
                                data = row("postSeqCount")
                                if not data:
                                    return "POST_AUTH_TRACE_INCOMPLETE"
                                limit = 16 if next625 else 8
                                count = number("postSeqCount", limit + 1)
                                if count < 0 or count > limit:
                                    return "POST_AUTH_TRACE_INCOMPLETE"
                            if next64:
                                data = row("startResult")
                                if not data:
                                    return "POST_AUTH_START_INCOMPLETE"
                                start = number("startResult", 9)
                                if next637:
                                    return _assess637(lines, row, start, avail, next640, next642, next645, next646, next647, next648, next649, next651, next652, next653, next654, next655, next656, next657, next658, next660, next661, next662, next663, next667, next668)
                                if next617 and (start or avail == 1):
                                    diag = _ncm617(lines)
                                    if not diag or avail != 1:
                                        return "POST_AUTH_NCM_INCOMPLETE"
                                    restore = diag["ncmRestore"]
                                    owns_alt = diag["ncmDataIf"] == 5 or (next628 and not next629)
                                    if (restore == 2 or (not owns_alt and restore)
                                            or (owns_alt and diag["ncmStage"] >= 3 and not restore)):
                                        return "CLEANUP"
                                    if not diag["ncmMacCtrlIf"]:
                                        return "POST_AUTH_AIRPLAY_MAC_UNUSABLE"
                                    if not diag["ncmOpen"]:
                                        if start == 0 and diag["ncmErr"]:
                                            return "POST_AUTH_AIRPLAY_NCM_FAILED"
                                        return "POST_AUTH_NCM_INCOMPLETE"
                                if start == 1:
                                    if next65:
                                        data = row("ncmOpen")
                                        if not data:
                                            return "POST_AUTH_NCM_INCOMPLETE"
                                        opened = number("ncmOpen", 2)
                                        ns = number("ncmNs", 9)
                                        na = number("ncmNa", 9)
                                        syn = number("ncmSyn", 9)
                                        nerr = number("ncmErr", 9)
                                        if not opened:
                                            return "POST_AUTH_AIRPLAY_NCM_FAILED"
                                        if next614:
                                            data = row("ncmTcpSynAck")
                                            if data:
                                                synack = number("ncmTcpSynAck", 9)
                                                estab = number("ncmTcpEstablished", 9)
                                                info = number("ncmRtspInfo", 9)
                                                if info >= 1:
                                                    return "POST_AUTH_AIRPLAY_INFO_ANSWERED"
                                                if estab >= 1:
                                                    return "POST_AUTH_AIRPLAY_TCP_ESTABLISHED"
                                                if synack >= 1:
                                                    return "POST_AUTH_AIRPLAY_SYN_ACK"
                                        if syn >= 1:
                                            return "POST_AUTH_AIRPLAY_TCP_SYN_SEEN"
                                        # Inbound traffic alone is not proof of a working OUT
                                        # path. Even a failed send can increment ncmProbeSent.
                                        if next617 and diag["ncmFrames"] and not diag["ncmOutOk"]:
                                            return "POST_AUTH_AIRPLAY_NCM_RX_ONLY"
                                        if next610:
                                            data = row("ncmPeer")
                                            if data:
                                                peer = number("ncmPeer", 2)
                                                probes = number("ncmProbeSent", 9)
                                                peer_na = number("ncmPeerNa", 9)
                                                echo_reply = number("ncmEchoReply", 9)
                                                if (peer_na >= 1 or echo_reply >= 1) and (
                                                        not next617 or (probes and diag["ncmFrames"] and diag["ncmOutOk"])):
                                                    return "POST_AUTH_AIRPLAY_OUT_REACHABLE"
                                                if probes >= 1:
                                                    if next617 and "nsOk" in diag:
                                                        if not (diag["nsOk"] or diag["echoOk"]):
                                                            return "POST_AUTH_AIRPLAY_PROBE_WRITE_FAILED"
                                                        if diag["naSeen"] or diag["echoSeen"]:
                                                            return "POST_AUTH_AIRPLAY_UNMATCHED_REPLY"
                                                    return "POST_AUTH_AIRPLAY_OUT_NO_REPLY"
                                        if next66:
                                            data = row("ncmMdns")
                                            if not data:
                                                return "POST_AUTH_NCM_INCOMPLETE"
                                            mdns = number("ncmMdns", 9)
                                            mreply = number("ncmMdnsReply", 9)
                                            mquery = number("ncmMdnsQuery", 9)
                                            if mreply >= 1:
                                                return "POST_AUTH_AIRPLAY_MDNS_REPLIED"
                                            if mquery >= 1:
                                                return "POST_AUTH_AIRPLAY_MDNS_QUERY"
                                            if next69:
                                                data = row("ncmMdnsAnnounce")
                                                if data and number("ncmMdnsAnnounce", 9) >= 1:
                                                    return "POST_AUTH_AIRPLAY_MDNS_ANNOUNCED"
                                        if ns >= 1 and na >= 1:
                                            return "POST_AUTH_AIRPLAY_NDP_READY"
                                        # An early write timeout is sticky. Later successful
                                        # writes are useful, but don't imply a peer response.
                                        if next617 and diag["ncmOutOk"]:
                                            if diag["ncmFrames"]:
                                                return "POST_AUTH_AIRPLAY_NCM_RX_OUT_SENT"
                                            return "POST_AUTH_AIRPLAY_NCM_OUT_ONLY"
                                        if nerr:
                                            return "POST_AUTH_NCM_ERROR"
                                        return "POST_AUTH_AIRPLAY_NCM_IDLE"
                                    return "POST_AUTH_CARPLAY_START_SENT"
                                if start in (2, 3):
                                    return "POST_AUTH_START_FAILED"
                                if start != 0:
                                    return "POST_AUTH_START_INCOMPLETE"
                            if avail == 1:
                                return "POST_AUTH_CARPLAY_AVAILABLE"
                            if avail == 0:
                                return "POST_AUTH_CARPLAY_UNAVAILABLE"
                            if avail == 2:
                                return "POST_AUTH_AVAILABILITY_NOT_SEEN" if next63 else "POST_AUTH_AVAILABILITY_UNKNOWN"
                            if avail == 3:
                                return "POST_AUTH_AVAILABILITY_FORMAT"
                            return "POST_AUTH_AVAILABILITY_INCOMPLETE"
                        return "POST_AUTH_IDENT_ACCEPTED"
                    if v1auth:
                        if version != 1:
                            return "V1AUTH_SYNC_INCOMPLETE"
                        data = row("authResult")
                        if not data:
                            return "MFI_AUTH_INCOMPLETE"
                        code = number("authResult", 9)
                        if code != 1:
                            return {2:"MFI_AUTH_REJECTED",3:"MFI_CERT_ONLY",
                                    4:"MFI_AUTH_TIMEOUT",5:"MFI_AUTH_FORMAT",
                                    6:"MFI_AUTH_IO",7:"MFI_AUTH_STOPPED",
                                    8:"MFI_NO_IDENTITY",9:"MFI_SIGN_FAILED",
                                    0:"MFI_AUTH_NOT_RUN"}.get(code,"MFI_AUTH_INCOMPLETE")
                        cert,challenge,signature = number("cert",4096),number("challenge",128),number("signature",64)
                        turns,auth_io,auth_err = number("turns",8),number("authIo",9),number("authErr",9)
                        if (min(cert,challenge,signature,turns,auth_io,auth_err)<0
                                or cert<64 or challenge!=32 or signature!=64
                                or turns!=2 or auth_io or auth_err):
                            return "MFI_AUTH_INCOMPLETE"
                        return "MFI_AUTH_ACCEPTED"
                    if csm:
                        if number("bytes") != 20+sessions*3+marker*6:
                            return "SYNC_INCOMPLETE"
                        data = row("cmResult")
                        code = number("cmResult",14)
                        if control1:
                            request = number("request",2)
                            message = number("kind",5)
                            # A different version or session ID can prevent
                            # negotiation. No control payload should be read.
                            if code == 2:
                                if (not matches("cmResult",kind=0,request=0,length=0,bytes=0,
                                                frames=0,ackOnly=0,repeat=0,io=0)
                                        or number("elapsedMs",0xffffffff)<0):
                                    return "CSM_INCOMPLETE"
                            elif (version != 1 or request < 0 or message < 0
                                  or bool(request) != (message == 2)
                                  or (code != 1 and message != 0)):
                                return "CSM_INCOMPLETE"
                        if code != 1:
                            return {2:"CSM_UNSUPPORTED",3:"CSM_TIMEOUT",4:"CSM_IO",5:"CSM_HEADER",
                                    6:"CSM_LENGTH",7:"CSM_CHECKSUM",8:"CSM_RESET",9:"CSM_SEQUENCE",
                                    10:"CSM_SESSION",11:"CSM_FRAMING",12:"CSM_RETRY",13:"CSM_BOUND",
                                    14:"CSM_STOPPED"}.get(code,"CSM_INCOMPLETE")
                        frames, count = number("frames",4),number("bytes",4056)
                        length = number("length",4056)
                        acks, repeat = number("ackOnly",7),number("repeat",1)
                        if (version != (1 if control1 else 2) or not matches("cmResult", cmResult=1, io=0)
                                or frames < 1 or min(acks,repeat,number("elapsedMs",0xffffffff))<0
                                or frames+acks+repeat>8 or not 6<=length<=count<=frames*1014):
                            return "CSM_INCOMPLETE"
                        if control1 and request:
                            return "CSM_CERT_REQUEST" if request==1 else "CSM_CHALLENGE_REQUEST"
                        if ident and not control1 and number("kind",5)==1:
                            data = row("idResult")
                            verdict = number("idResult",14 if power else 13)
                            if power:
                                check = number("powerCheck",2)
                                if check==2 and verdict==5 and matches("idResult",sent=0,tx=0,frames=0,rx=0):
                                    return "POWER_CODEC_FAILED"
                                if check<0 or (check!=1 and not (verdict==5 and check==0)):
                                    return "IDENT_INCOMPLETE"
                            if verdict==5 and matches("idResult",sent=0,tx=0,frames=0,rx=0):
                                return "IDENT_SKIPPED"
                            if length!=6 or count!=6:
                                return "IDENT_INCOMPLETE"
                            if verdict not in (1,2,3,4,12,13,14):
                                return {6:"IDENT_TIMEOUT",7:"IDENT_LINK",8:"IDENT_ORDER",
                                        9:"IDENT_FORMAT",10:"IDENT_STOPPED",11:"IDENT_IO"}.get(
                                            verdict,"IDENT_INCOMPLETE")
                            size, rx = number("length",2048),number("rx",2048)
                            frames, acks = number("frames",4),number("ackOnly",7)
                            mask, other = number("mask",0x7fffffff), number("other",510)
                            follow, rejected = number("follow",7 if power else 6),number("rejectedCaps",31 if power else 63 if caps else 7)
                            io = number("io",99)
                            # MF01 took the short, empty-list branch. Never infer
                            # authentication from a 172-byte 5.5 descriptor.
                            short55 = mfi and number("tx")==172
                            if short55 and (verdict!=2 or not matches("authResult",authResult=0,
                                    cert=0,challenge=0,signature=0,turns=0,authIo=0,authErr=0,authMs=0)):
                                return "IDENT_INCOMPLETE"
                            expected = 178 if power else 182 if caps else 176 if mfi and not short55 else 172 if desc else 161
                            if caps:
                                cancel, err = number("cancel",3),number("cancelIO",99)
                                sent_mask = number("rejectedSent",7)
                                if (min(cancel,err,sent_mask)<0 or bool(cancel)!=(verdict==2)
                                        or bool(err)!=(cancel==2) or (sent_mask and not mask&64)
                                        or (verdict==2 and rx>size and cancel!=3)
                                        or 4*(mask.bit_count()+other)+2*(sent_mask.bit_count()+rejected.bit_count())>size-6):
                                    return "IDENT_INCOMPLETE"
                            if (not matches("idResult",sent=1,tx=expected)
                                    or min(follow,rejected,io)<0
                                    or (io and not (verdict==1 and (follow==6 or (follow==5 and io==3))))
                                    or (verdict==1) != bool(follow)
                                    or (follow in (1,2,3,4) and rx<size+6)
                                    or (verdict==14 and size<12)
                                    or (follow==7 and rx<size+12)
                                    or (rejected and (verdict!=2 or not mask&128))
                                    or min(mask,other,acks,number("elapsedMs",0xffffffff))<0
                                    or not 1<=frames<=4 or frames+acks>8
                                    or not 6<=size<=rx<=frames*1014
                                    or (verdict!=2 and (mask or other))
                                    or (verdict==2 and (mask.bit_count()+other)*4>size-6)
                                    or (verdict==1 and size!=6)):
                                return "IDENT_INCOMPLETE"
                            if verdict==1:
                                if mfi:
                                    data = row("authResult")
                                    code = number("authResult",9)
                                    if not data:
                                        return "MFI_AUTH_INCOMPLETE"
                                    if code != 1:
                                        return {2:"MFI_AUTH_REJECTED",3:"MFI_CERT_ONLY",
                                                4:"MFI_AUTH_TIMEOUT",5:"MFI_AUTH_FORMAT",
                                                6:"MFI_AUTH_IO",7:"MFI_AUTH_STOPPED",
                                                8:"MFI_NO_IDENTITY",9:"MFI_SIGN_FAILED",
                                                0:"MFI_AUTH_NOT_RUN"}.get(code,"MFI_AUTH_INCOMPLETE")
                                    cert,challenge,signature = number("cert",4096),number("challenge",128),number("signature",64)
                                    turns,auth_io,auth_err = number("turns",8),number("authIo",9),number("authErr",9)
                                    if (min(cert,challenge,signature,turns,auth_io,auth_err)<0
                                            or cert<64 or challenge!=32 or signature!=64
                                            or turns!=2 or auth_io or auth_err):
                                        return "MFI_AUTH_INCOMPLETE"
                                    return "MFI_AUTH_ACCEPTED"
                                return {1:"IDENT_ACCEPTED_AUTH_REQUEST",2:"IDENT_ACCEPTED_CARPLAY_NOTICE",
                                        3:"IDENT_ACCEPTED_AUTH_STATUS",4:"IDENT_ACCEPTED_OTHER",
                                        5:"IDENT_ACCEPTED_ONLY",6:"IDENT_ACCEPTED_FOLLOW_ERROR",
                                        7:"IDENT_ACCEPTED_POWER_UPDATE"}[follow]
                            return {14:"IDENT_POWER_UPDATE",13:"IDENT_CARPLAY_NOTICE",2:"IDENT_REJECTED",
                                    3:"IDENT_AUTH_REQUEST",4:"IDENT_OTHER",12:"IDENT_AGAIN"}[verdict]
                        return {1:"CSM_IDENTIFICATION_REQUEST",2:"CSM_AUTH_REQUEST",
                                3:"CSM_AUTH_STATUS",4:"CSM_IDENTIFICATION_STATUS",
                                5:"CSM_OTHER"}.get(number("kind",5),"CSM_INCOMPLETE")
                    return "IAP2_SYNC_ONLY"
                return "CARKIT_TLS_ONLY"
            else:
                return {"3":"SERVICE_UNSAFE_OFFER", "4":"SERVICE_CONNECT", "5":"SERVICE_TLS",
                        "6":"SERVICE_KEY", "7":"SERVICE_TLS_CLOSE", "8":"SERVICE_CLOSE",
                        "9":"SERVICE_STOPPED"}.get(kind,"SERVICE_INCOMPLETE")
        return {"1":"CARKIT_PORT_ONLY","2":"INVALID_SERVICE","3":"SERVICE_LIMIT",
                "4":"SERVICE_DENIED","5":"SERVICE_ERROR","6":"KIT_FORMAT",
                "7":"KIT_BINARY"}.get(code,"KIT_INCOMPLETE")
    return "PAIR_TLS12_ONLY"


# Labels for identification fields used by our two development profiles.
ID_LABELS = {
    0: "Name", 1: "Model", 2: "Manufacturer", 3: "SerialNumber",
    4: "FirmwareVersion", 5: "HardwareVersion",
    6: "MessagesSentByAccessory", 7: "MessagesReceivedFromDevice",
    8: "PowerProvidingCapability", 9: "MaximumCurrentDrawnFromDevice",
    12: "CurrentLanguage", 13: "SupportedLanguage", 16: "USBHostTransport",
}


def _observation617(text, verdict):
    if (text.lstrip("\ufeff").startswith(NCM_HEADERS)
            and (verdict.startswith("POST_AUTH_AIRPLAY_") or verdict == "POST_AUTH_NCM_ERROR")):
        return _ncm617(text.splitlines())
    return {}


def _metrics617(data):
    values = {"mode": "AB"[data["ncmMode"] - 1]}
    for name in ("ncmUif ncmCtrlIf ncmDataIf ncmMacCtrlIf ncmMacRead ncmIdMatch "
                 "ncmStage ncmOpen startResult ncmStartRetry ncmMs ncmInTry ncmInTimeout "
                 "ncmBlocks ncmFrames ncmFirstFrameMs ncmOutTry ncmOutTimeout ncmOutOk "
                 "ncmFirstOutMs ncmNs ncmNa ncmProbeSent ncmPeerNa ncmEchoReply "
                 "ncmSyn ncmTcpOther ncmTcpSynAck ncmTcpEstablished ncmTcpData "
                 "ncmRtspInfo ncmNextMethod ncmNextPath ncmNextLen ncmErr ncmRestore").split():
        values[name] = str(data[name])
    if not data["ncmOpen"]:
        values["synScope"] = "not-observed"
    elif "ncmFirstSynLocal" in data:
        values["synScope"] = "all-ipv6"
    elif "ncmSynAny" in data:
        values["synScope"] = "local-ipv6"
    else:
        values["synScope"] = "target-only"
    values["firstSynDestination"] = _first_syn_destination(data)
    # A first event can occur within the first clock tick, so 0 ms is valid.
    if not data["ncmFrames"]:
        values["ncmFirstFrameMs"] = "-"
    if not data["ncmOutOk"]:
        values["ncmFirstOutMs"] = "-"
    if "ncmLinkReadyMs" in data:
        for name in ("ncmLinkReadyMs ncmFirstStartMs ncmStartCount ncmFirstNsMs "
                     "ncmFirstPeerNaMs ncmSynAny ncmFirstSynMs ncmFirstSynPort "
                     "ncmFirstDataMs ncmFirstInfoMs ncmMuxCount ncmMuxOverflow").split():
            values[name] = str(data[name])
    if "ncmStartAgainMs" in data:
        for name in ("ncmStartAgainMs ncmFirstSynLocal ncmIpv4 ncmArp "
                     "ncmRs ncmRa ncmMld ncmDhcp6").split():
            values[name] = str(data[name])
    return values


def compare(first, second):
    """Print A then B regardless of file order. Do not rank generic IPv6 traffic."""
    if any(t.lstrip("\ufeff").startswith(HEADER631) for t in (first, second)):
        raise ValueError("6.31 is a read-only system report; use --details")
    if any(t.lstrip("\ufeff").startswith(SINGLE_HEADERS) for t in (first, second)):
        raise ValueError("6.19 and 6.21–6.29 use a single report; use --details")
    modes = {}
    if not any(first.lstrip("\ufeff").startswith(h) and second.lstrip("\ufeff").startswith(h)
               for h in AB_HEADERS):
        raise ValueError("cannot compare different diagnostic versions")
    for text in (first, second):
        verdict = assess(text)
        data = _observation617(text, verdict)
        if not data:
            raise ValueError(f"expected a complete 6.17, 6.18 or 6.20 NCM diagnostic, got {verdict}")
        metrics = _metrics617(data)
        if "macRelation" in data:
            if data["macRelation"] != 2 or not data["ncmOpen"] or data["startResult"] != 1:
                raise ValueError("6.20 requires two valid MAC sources and a started observation")
            metrics["macRelation"] = "different"
        modes[data["ncmMode"]] = (metrics, verdict)
    if len(modes) != 2:
        raise ValueError("expected one mode A and one mode B report")
    (a, va), (b, vb) = modes[1], modes[2]
    rows = [f"A: {va}", f"B: {vb}"]
    rows.extend(f"{key:<20} {a[key]:>10} {b[key]:>10}" for key in a)
    return "\n".join(rows)


def summary(text, *, details=False):
    verdict = _assess(text, details673=details)
    if verdict.startswith("SD673_"):
        return verdict
    if details and text.lstrip("\ufeff").startswith((HEADER666, HEADER667, HEADER668)):
        if verdict in ("POST_AUTH_START_FAILED", "POST_AUTH_CARPLAY_AVAILABLE"):
            return verdict + "\n" + link666.details(text)
        if verdict == "POST_AUTH_NCM_INCOMPLETE":
            why = link666.trace_error(text.lstrip("\ufeff").strip().splitlines())
            if why:
                return verdict + "\nstart666 invalid: " + why
    if (details and text.lstrip("\ufeff").startswith((HEADER668, HEADER667, HEADER666, HEADER665, HEADER664, HEADER663, HEADER662, HEADER661, HEADER660, HEADER659, HEADER658))
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        hdr = text.lstrip("\ufeff")
        trace = link666.details(text) + "\n" if hdr.startswith((HEADER666, HEADER667, HEADER668)) else ""
        startup = link668.details(text) + "\n" if hdr.startswith(HEADER668) else ""
        m4trace = postm4_667.details(text) + "\n" if hdr.startswith((HEADER667, HEADER668)) else ""
        link3 = link663.details(text) + "\n" if hdr.startswith((HEADER668, HEADER667, HEADER666, HEADER665, HEADER664, HEADER663)) else ""
        link2 = link662.details(text) + "\n" if hdr.startswith((HEADER668, HEADER667, HEADER666, HEADER665, HEADER664, HEADER663, HEADER662)) else ""
        link1 = link661.details(text) + "\n" if hdr.startswith((HEADER668, HEADER667, HEADER666, HEADER665, HEADER664, HEADER663, HEADER662, HEADER661)) else ""
        link = link660.details(text) + "\n" if hdr.startswith((HEADER668, HEADER667, HEADER666, HEADER665, HEADER664, HEADER663, HEADER662, HEADER661, HEADER660)) else ""
        return verdict + "\n" + trace + startup + m4trace + link3 + link2 + link1 + link + postm4_658.details(text) + "\n" + postm4_657.details(text) + "\n" + postm4_656.details(text) + "\n" + verify655.details(text) + "\n" + events654.details(text) + "\n" + delivery653.details(text)
    if (details and text.lstrip("\ufeff").startswith(HEADER657)
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        return verdict + "\n" + postm4_657.details(text) + "\n" + postm4_656.details(text) + "\n" + verify655.details(text) + "\n" + events654.details(text) + "\n" + delivery653.details(text)
    if (details and text.lstrip("\ufeff").startswith(HEADER656)
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        return verdict + "\n" + postm4_656.details(text) + "\n" + verify655.details(text) + "\n" + events654.details(text) + "\n" + delivery653.details(text)
    if (details and text.lstrip("\ufeff").startswith(HEADER655)
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        return verdict + "\n" + verify655.details(text) + "\n" + events654.details(text) + "\n" + delivery653.details(text)
    if (details and text.lstrip("\ufeff").startswith(HEADER654)
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        return verdict + "\n" + events654.details(text) + "\n" + delivery653.details(text)
    if (details and text.lstrip("\ufeff").startswith(HEADER653)
            and (verdict.startswith("HOST637_") or verdict == "POST_AUTH_NCM_ERROR")):
        return verdict + "\n" + delivery653.details(text)
    if details and verdict.startswith("HOST636_"):
        _, metrics = host636_check.evaluate(text.lstrip("\ufeff").strip().splitlines())
        return verdict + ("\n" + " ".join(f"{k}={v}" for k,v in metrics.items()) if metrics else "")
    if details and verdict.startswith("HOST635_"):
        _, metrics = host635_check.evaluate(text.lstrip("\ufeff").strip().splitlines())
        return verdict + ("\n" + " ".join(f"{k}={v}" for k,v in metrics.items()) if metrics else "")
    if details and verdict.startswith("HOST634_"):
        _, metrics = host634_check.evaluate(text.lstrip("\ufeff").strip().splitlines())
        return verdict + ("\n" + " ".join(f"{k}={v}" for k,v in metrics.items()) if metrics else "")
    if details and verdict.startswith("CDC31_"):
        _, metrics = cdc31_check.evaluate(text)
        if not metrics:
            return verdict
        metrics.update(cdc31_check.registry_evidence(text.splitlines()))
        pairs = [f"{k}={v}" for k, v in metrics.items()]
        return verdict + "\n" + "\n".join(" ".join(pairs[i:i+4]) for i in range(0, len(pairs), 4))
    if details and verdict.startswith("PASSIVE_"):
        _, metrics = passive630.evaluate(text.lstrip("﻿").strip().splitlines())
        if not metrics:
            return verdict + "\nsynScope=not-observed" if verdict in (
                "PASSIVE_OPEN_FAILED", "PASSIVE_NOT_OBSERVED", "PASSIVE_NO_CALLBACK") else verdict
        items = [f"{key}={value}" for key, value in metrics.items()]
        return verdict + "\npassive=1 synScope=all-ipv6 checksumRequired=1\n" + "\n".join(
            " ".join(items[i:i+4]) for i in range(0, len(items), 4))
    if details:
        data = _observation617(text, verdict)
        if data:
            metrics = _metrics617(data)
            if "macRelation" in data:
                if text.lstrip("\ufeff").startswith(SINGLE_HEADERS):
                    metrics.pop("mode")
                states = ("unknown", "absent", "io-error", "invalid", "valid")
                metrics["ctrl2"] = states[data["mac2State"]]
                metrics["ctrl4"] = states[data["mac4State"]]
                metrics["macRelation"] = ("unknown", "same", "different")[data["macRelation"]]
            if "nsOk" in data:
                for name in " ".join(REPLY_ROWS + (OBS_ROWS if "mdLocal" in data else ())).split():
                    metrics[name] = data[name]
                if not data["ncmPeerNa"]:
                    metrics["naMs"] = "-"
                if not data["ncmEchoReply"]:
                    metrics["echoMs"] = "-"
            if "rrA" in data:
                for name in " ".join(RR_ROWS).split():
                    metrics[name] = data[name]
            if "rnPtrAirplay" in data:
                for name in " ".join(RN_ROWS).split():
                    metrics[name] = data[name]
                for i in range(1, data["rnOtherNames"] + 1):
                    for field in ("Len", "Hash", "Ptr", "PtrZ", "Srv", "SrvZ"):
                        key = f"rnOth{i}{field}"
                        metrics[key] = data[key]
            if "ncmMuxCount" in data:
                for i in range(data["ncmMuxCount"]):
                    metrics[f"ncmMuxMsg{i}"] = f"{data[f'ncmMuxMsg{i}Kind']}/{data[f'ncmMuxMsg{i}Len']}"
            pairs = [f"{k}={v}" for k, v in metrics.items()]
            return verdict + "\n" + "\n".join(
                " ".join(pairs[i:i+4]) for i in range(0, len(pairs), 4))
        if (verdict == "POST_AUTH_AVAILABILITY_NOT_SEEN"
                and text.lstrip("\ufeff").startswith(NCM_HEADERS)):
            return verdict + "\nsynScope=not-observed firstSynDestination=not-observed"
        # Before the USB callback only the UI selection may be available.
        if (text.lstrip("\ufeff").startswith(AB_HEADERS)
                and verdict not in ("LEAK", "INCOMPLETE", "MIXED_REPORT", "POST_AUTH_NCM_INCOMPLETE")):
            modes = [line for line in text.splitlines() if line.startswith("selectedMode=")]
            if modes in (["selectedMode=1"], ["selectedMode=2"]):
                return verdict + ("\nmode=A" if modes[0].endswith("1") else "\nmode=B")
    if details and verdict in ("CSM_CERT_REQUEST", "CSM_CHALLENGE_REQUEST"):
        line = next(s for s in text.splitlines() if s.startswith("cmResult="))
        data = dict(v.split("=", 1) for v in line.split() if "=" in v)
        return (verdict + "\ncontrol v1 matched, first message length = "
                + str(int(data["length"])) + ", elapsed ms = " + str(int(data["elapsedMs"]))
                + f"\nframes = {int(data['frames'])}, unclassified trailing bytes = "
                + str(int(data["bytes"]) - int(data["length"]))
                + "\nreceive-only observer, no accessory authentication response or CarPlay session")
    if not details or verdict != "IDENT_REJECTED":
        return verdict
    # assess already verified a unique row, numeric range and response length.
    line = next(s for s in text.splitlines() if s.startswith("idResult="))
    data = dict(v.split("=", 1) for v in line.split() if "=" in v)
    mask = int(data["mask"])
    fields = [f"{n} ({ID_LABELS.get(n, 'unknown')})" for n in range(31) if mask & (1 << n)]
    more = ""
    header = text.lstrip("\ufeff")
    power = header.startswith("CEProbe 5.7 / ")
    # A six-byte message header and a four-byte field header consume
    # this entire response. In contrast, an unknown ID consumes two bytes
    # and is explicitly marked by bit 4 in the 5.6/5.7 outbound mask.
    empty6 = (mask == 64 and int(data["other"]) == 0 and int(data["length"]) == 10
              and int(data["rejectedCaps"]) == 0 and data.get("rejectedSent", "0") == "0")
    empty_label = "empty list (no message IDs)"
    if power or header.startswith("CEProbe 5.6 / "):
        codes = int(data["rejectedSent"])
        sent_labels = ((1,"StartPowerUpdates"),(2,"StopPowerUpdates")) if power else (
            (1,"IdentificationInformation"),(2,"CancelIdentification"))
        names = [v for k,v in (*sent_labels,(4,"other (unrecognized message ID)")) if k & codes]
        outbound = empty_label if empty6 else (", ".join(names) or "unspecified")
        more = ("\nrejected outbound messages = " + outbound
                + "\ncancel = " + ("none","sent","send error","skipped")[int(data["cancel"])])
        if mask & 128:
            received = int(data["rejectedCaps"])
            labels = ((1, "CarPlayAvailability"), (2, "authentication request"),
                      (4, "authentication status"))
            labels += ((8,"PowerUpdate"),(16,"other")) if power else (
                (8,"StartIdentification"),(16,"IdentificationAccepted"),(32,"IdentificationRejected"))
            more += "\nrejected inbound messages = " + (", ".join(
                name for bit, name in labels if received & bit) or "unspecified")
    elif empty6:
        more = "\nrejected outbound messages = " + empty_label
    return (verdict + "\nrejected fields = " + (", ".join(fields) or "unspecified")
            + f"\nother = {int(data['other'])}, rejectedCaps = {int(data['rejectedCaps'])}" + more)


def read_report(path):
    raw = path.read_bytes()
    return raw.decode("utf-16" if raw.startswith((BOM_UTF16_LE, BOM_UTF16_BE)) else "utf-8-sig")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path)
    options = cli.add_mutually_exclusive_group()
    options.add_argument("--details", action="store_true", help="Show counters for the identified stage")
    options.add_argument("--compare", type=Path, metavar="REPORT", help="Compare mode A and B from the same version (6.17, 6.18 or 6.20)")
    args = cli.parse_args()
    try:
        text = read_report(args.report)
        if args.compare:
            print(compare(text, read_report(args.compare)))
        else:
            print(summary(text, details=args.details))
    except (OSError, ValueError) as exc:
        cli.error(str(exc))
