"""Read-only 6.74 passive screen-channel metadata checker (R1). Never certify a decoded/rendered frame."""
import re

if __package__:
    from . import link666, link668, report673
else:
    import link666, link668, report673

PREFIX = "CEProbe 6.74 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 screen-meta + full-duplex + p7b-keep + 60s / SD"
VERDICT = "SD674_SCREEN_METADATA"

_STOP_NAMES = {
    0: "NONE",
    1: "WINDOW_STOP_CLEAN",
    2: "WINDOW_STOP_PARTIAL_HDR",
    3: "WINDOW_STOP_PARTIAL_BODY",
    4: "PEER_EOF_CLEAN",
    5: "PEER_EOF_PARTIAL_HDR",
    6: "PEER_EOF_PARTIAL_BODY",
    7: "OVERSIZE_BODY",
    8: "TCP_ERR",
    9: "CONCURRENT_UNCLASSIFIED",
}

_ST10_NAMES = {
    0: "NOT_REACHED",
    1: "NO_BYTES",
    2: "KEEPALIVE_ONLY",
    3: "CONFIG_NO_VIDEO",
    4: "VIDEO_CANDIDATE",
    5: "INCOMPLETE_OR_OTHER",
}

_ROWS = tuple(tuple(row.split()) for row in (
    "lwMac lwSyn7000 lwStage lwAccepted lwBytes lwClosed lwErrors lwRxBlocks lwStartRetry lwErr lwMs",
    "lwTFlags lwTReady lwTBootMs lwTReadyMs lwTStartAtMs lwTStartDoneMs lwTPumpMs lwTInMs",
    "lwTSaMs lwTAcceptedMs lwTDataMs lwTClosedMs lwTPreFirstMs lwTPreIdMs lwTMaxGap lwTPumpCalls lwTInSubmits",
    "lwTPoll lwTPollMsg lwTPollTimeout lwTPollError lwTPollStored lwTPollMore",
    "trace666Polls trace666Sends trace666Lost",
    "trace668Starts trace668Lost trace668LastCtrlAt trace668Nd trace668NdLost",
    "lwS645Armed lwS645Svc lwS645InMs lwS645MaxNoIn lwS645OutTo lwS645OutStop lwS645InTo lwS645InStop "
    "lwS645OutMaxMs lwS645PollMs lwS645MaxPoll",
    "lwN670MfiCertLen lwN670SapBodyLen lwN670EncRespErr lwN670Setup1Seen lwN670Setup2Seen "
    "lwN670RecordSeen lwN670CommandSeen lwN670FeedbackSeen",
    "lwN670TeardownSeen lwN670OtherRtspSeen lwN670EvAccepted lwN670EvRxBytes lwN670NtpRx lwN670NtpTx "
    "lwN670ScrAccepted lwN670ScrRxBytes",
    "lwS674Accepts lwS674Reconnects lwS674ConcurrentAccepts lwS674PeerEofCount lwS674ErrCount "
    "lwS674OversizeCount lwS674StopReason lwS674StateAt10s",
    "lwS674RxBytes lwS674CompleteWireBytes lwS674PartialBytes lwS674UnclassifiedBytes "
    "lwS674PartialKind lwS674PartialExpected lwS674PartialHdrBytes lwS674PartialBodyBytes",
    "lwS674KeepaliveMsgs lwS674ConfigMsgs lwS674VideoCandMsgs lwS674EmptyVideoMsgs "
    "lwS674NonEmptyKeepaliveMsgs lwS674UnknownOpMsgs",
    "lwS674TimeFlags lwS674AcceptMs lwS674FirstRxRelMs lwS674LastRxRelMs "
    "lwS674FirstCfgRelMs lwS674FirstCandRelMs lwS674StopRelMs",
    "wipe46 dllWiped preWiped muxConns muxTx muxRx muxReads partialAcks",
    "RuleAbsent cleanupCode",
    "dllRemoved",
))
_KEYS = frozenset(name for row in _ROWS for name in row)
_EVENT = re.compile(r"([PS])66 ([0-9]{1,10}) ([0-9]{1,5}) ([0-9]{1,5})")


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _counters(lines):
    values, events, starts = {}, [], []
    row = 0
    for line in lines[1:-1]:
        in_trace = "trace666Polls" in values and "trace668Starts" not in values
        if line.lstrip().startswith(("P66", "S66")):
            event = _EVENT.fullmatch(line)
            _require(in_trace and event and len(events) < link666.MAX_POLLS + link666.MAX_SENDS,
                     "trace-row")
            events.append((event[1], int(event[2]), int(event[3]), int(event[4])))
            continue
        if line.lstrip().startswith("A68"):
            _require("trace668Starts" in values and "lwS645Armed" not in values and
                     len(starts) < link668.MAX_STARTS, "start-row")
            a = link668._row(line, "A68 ", link668.A_FIELDS)
            starts.append((a["at"], a["reason"], min(a["rc"], 31)))
            continue
        tokens = [t.partition("=") for t in line.split()]
        names = tuple(k for k, _, _ in tokens)
        if not _KEYS.intersection(names):
            _require(not in_trace and not line.lstrip().startswith(("trace666", "trace668", "lwN670", "lwS674")),
                     "unexpected-row")
            continue
        _require(row < len(_ROWS) and names == _ROWS[row] and line == line.lstrip(), "counter-row")
        for key, _, val in tokens:
            _require(val.isascii() and val.isdecimal() and len(val) <= 10 and int(val) <= 0xffffffff,
                     "counter-value")
            _require(key not in values, "duplicate-key")
            values[key] = int(val)
        row += 1
    _require(row == len(_ROWS), "missing-row")
    attempts = values["trace668Starts"] + values["trace668Lost"]
    _require(len(starts) == values["trace668Starts"] == min(link668.MAX_STARTS, attempts), "start-count")
    sent = [(at, reason, rc) for op, at, reason, rc in events if op == "S"]
    _require(starts == sent[:len(starts)], "start-snapshot")
    _require(bool(values["lwTFlags"] & 4) == bool(sent) and
             (not sent or sent[0][0] == values["lwTStartAtMs"]), "start-clock")
    _validate_screen674(values)
    return values, events, sent


def _validate_screen674(d):
    accepts = d["lwS674Accepts"]
    reconnects = d["lwS674Reconnects"]
    concurrent = d["lwS674ConcurrentAccepts"]
    peer_eof = d["lwS674PeerEofCount"]
    err = d["lwS674ErrCount"]
    oversize = d["lwS674OversizeCount"]
    stop_reason = d["lwS674StopReason"]
    st10 = d["lwS674StateAt10s"]

    rx = d["lwS674RxBytes"]
    complete = d["lwS674CompleteWireBytes"]
    partial = d["lwS674PartialBytes"]
    unclass = d["lwS674UnclassifiedBytes"]
    pkind = d["lwS674PartialKind"]
    pexp = d["lwS674PartialExpected"]
    phdr = d["lwS674PartialHdrBytes"]
    pbody = d["lwS674PartialBodyBytes"]

    ka = d["lwS674KeepaliveMsgs"]
    cfg = d["lwS674ConfigMsgs"]
    vid = d["lwS674VideoCandMsgs"]
    empty_vid = d["lwS674EmptyVideoMsgs"]
    nonempty_ka = d["lwS674NonEmptyKeepaliveMsgs"]
    unk_op = d["lwS674UnknownOpMsgs"]
    total_msgs = ka + cfg + vid + empty_vid + nonempty_ka + unk_op

    tf = d["lwS674TimeFlags"]
    acc_ms = d["lwS674AcceptMs"]
    first_rx = d["lwS674FirstRxRelMs"]
    last_rx = d["lwS674LastRxRelMs"]
    first_cfg = d["lwS674FirstCfgRelMs"]
    first_cand = d["lwS674FirstCandRelMs"]
    stop_rel = d["lwS674StopRelMs"]

    _require(accepts == d["lwN670ScrAccepted"], "scr-accept-mismatch")
    _require(rx == d["lwN670ScrRxBytes"], "scr-rx-mismatch")
    _require(rx == complete + partial + unclass, "scr-byte-conservation")
    _require(stop_reason in _STOP_NAMES, "scr-stop-reason")
    _require(st10 in _ST10_NAMES, "scr-state10s")
    _require(pkind in (0, 1, 2), "scr-partial-kind")
    _require(tf <= 0x7f, "scr-timeflags")

    if accepts == 0:
        _require(
            rx == 0 and complete == 0 and partial == 0 and unclass == 0 and
            total_msgs == 0 and reconnects == 0 and concurrent == 0 and
            peer_eof == 0 and err == 0 and oversize == 0 and
            pkind == 0 and pexp == 0 and phdr == 0 and pbody == 0 and
            tf == 0 and stop_reason == 0 and st10 == 0 and
            acc_ms == 0 and first_rx == 0 and last_rx == 0 and
            first_cfg == 0 and first_cand == 0 and stop_rel == 0,
            "scr-zero-accept-inconsistent",
        )
        return

    _require(accepts == 1 + reconnects + concurrent, "scr-accept-breakdown")
    _require(bool(tf & 1), "scr-missing-accept-time")
    _require(stop_reason != 0, "scr-missing-stop-reason")

    if stop_reason in (4, 5, 6):
        _require(peer_eof > 0, "scr-stop-eof-missing-count")
    if stop_reason == 8:
        _require(err > 0, "scr-stop-err-missing-count")
    if stop_reason == 7:
        _require(oversize > 0 and unclass >= 128, "scr-stop-oversize-missing")
    if stop_reason == 9:
        _require(concurrent > 0, "scr-stop-concurrent-missing")
    if stop_reason in (2, 5):
        _require(partial > 0, "scr-stop-partial-hdr-empty")
    if stop_reason in (3, 6):
        _require(partial >= 128, "scr-stop-partial-body-empty")

    _require(complete >= total_msgs * 128 + vid + nonempty_ka, "scr-wire-min")
    if cfg == 0 and vid == 0 and nonempty_ka == 0 and unk_op == 0:
        _require(complete == (ka + empty_vid) * 128, "scr-wire-exact")

    multi = reconnects > 0 or concurrent > 0

    if pkind == 1:
        _require(1 <= phdr < 128 and pbody == 0 and pexp == 128 and partial >= phdr, "scr-partial-hdr")
        if not multi:
            _require(partial == phdr, "scr-partial-hdr-exact")
    elif pkind == 2:
        _require(phdr == 0 and pbody < pexp and 1 <= pexp <= 8388608 and partial >= 128 + pbody,
                 "scr-partial-body")
        if not multi:
            _require(partial == 128 + pbody, "scr-partial-body-exact")
    else:
        _require(phdr == 0 and pbody == 0 and pexp == 0, "scr-partial-none")
        if not multi:
            _require(partial == 0, "scr-partial-none-nonzero")

    if multi:
        _require(not (tf & (2 | 4 | 8 | 16 | 32 | 64)) and st10 == 0, "scr-multi-timing-present")
        _require(first_rx == 0 and last_rx == 0 and first_cfg == 0 and first_cand == 0 and stop_rel == 0,
                 "scr-multi-rel-nonzero")
        return

    # Single-connection timing & 10s snapshot self-consistency.
    _require(bool(tf & 32), "scr-missing-stop-time")
    _require((rx > 0) == bool(tf & 2) == bool(tf & 4), "scr-rx-time-flag")
    _require((cfg > 0) == bool(tf & 8), "scr-cfg-time-flag")
    _require((vid > 0) == bool(tf & 16), "scr-cand-time-flag")
    if rx == 0:
        _require(first_rx == 0 and last_rx == 0, "scr-no-rx-nonzero")
    else:
        _require(first_rx <= last_rx <= stop_rel, "scr-rx-time-order")
    if cfg == 0:
        _require(first_cfg == 0, "scr-no-cfg-nonzero")
    else:
        _require(first_rx <= first_cfg <= last_rx, "scr-cfg-time-order")
    if vid == 0:
        _require(first_cand == 0, "scr-no-cand-nonzero")
    else:
        _require(first_rx <= first_cand <= last_rx, "scr-cand-time-order")

    _require(bool(tf & 64) == (stop_rel >= 10000), "scr-10s-flag-stop-mismatch")
    if not (tf & 64):
        _require(st10 == 0, "scr-10s-state-premature")
    else:
        _require(st10 != 0, "scr-10s-state-missing")
        if st10 == 4:
            _require(vid > 0 and first_cand < 10000, "scr-10s-cand-inconsistent")
        elif st10 == 3:
            _require(cfg > 0 and first_cfg < 10000 and (vid == 0 or first_cand >= 10000),
                     "scr-10s-cfg-inconsistent")
        elif st10 == 2:
            _require(ka > 0 and rx > 0 and first_rx < 10000 and
                     (cfg == 0 or first_cfg >= 10000) and (vid == 0 or first_cand >= 10000),
                     "scr-10s-ka-inconsistent")
        elif st10 == 1:
            _require(rx == 0 or first_rx >= 10000, "scr-10s-nobytes-inconsistent")
        elif st10 == 5:
            _require(rx > 0 and first_rx < 10000 and (vid == 0 or first_cand >= 10000),
                     "scr-10s-other-inconsistent")


def classify_screen(d):
    """Classify screen channel strictly from 6.74 passive metadata counters."""
    if d["lwS674Accepts"] == 0:
        return "NO_ACCEPT"
    if d["lwS674RxBytes"] == 0:
        return "ACCEPTED_NO_BYTES"
    if d["lwS674VideoCandMsgs"] > 0:
        return "COMPLETE_VIDEO_CANDIDATE"
    if d["lwS674UnclassifiedBytes"] > 0 or d["lwS674StopReason"] in (7, 8, 9):
        return "UNKNOWN"
    if d["lwS674PartialBytes"] > 0:
        return "INCOMPLETE_MESSAGE"
    if d["lwS674ConfigMsgs"] > 0:
        return "CONFIG_NO_VIDEO_CANDIDATE"
    if (d["lwS674KeepaliveMsgs"] > 0 and d["lwS674EmptyVideoMsgs"] == 0 and
            d["lwS674NonEmptyKeepaliveMsgs"] == 0 and d["lwS674UnknownOpMsgs"] == 0):
        return "KEEPALIVE_ONLY"
    return "INSUFFICIENT_EVIDENCE"


def _fmt_rel(tf, bit, value):
    return str(value) if (tf & bit) else "NA"


def summary(lines, lab_fields, *, details=False):
    """Explicitly limited to 6.74 passive screen metadata; never reports decoded or presented frames."""
    if not lines or lines[0] != HEADER:
        return "WRONG_VERSION"
    if any(line.lstrip().startswith("CEProbe ") for line in lines[1:]) or any(
            token.partition("=")[0] in lab_fields for line in lines for token in line.split() if "=" in token):
        return "MIXED_REPORT"
    if lines[-1] != "[END]" or sum(line.strip() == "[END]" for line in lines) != 1:
        return "INCOMPLETE"
    try:
        d, events, sent = _counters(lines)
        last_poll = report673._poll_trace(d, events)
    except ValueError as exc:
        return "SD674_INCONSISTENT" + ("\nreason=" + str(exc) if details else "")
    if (d["RuleAbsent"], d["cleanupCode"], d["dllRemoved"]) != (1, 0, 1):
        return "CLEANUP"
    if (d["wipe46"], d["dllWiped"], d["preWiped"]) != (1, 1, 1):
        return "WIPE"
    if not details:
        return VERDICT

    screen = classify_screen(d)
    tf = d["lwS674TimeFlags"]
    multi = d["lwS674Reconnects"] > 0 or d["lwS674ConcurrentAccepts"] > 0
    if d["lwS674Accepts"] == 0:
        win10 = "NO_ACCEPT"
        at10_str = _ST10_NAMES[d["lwS674StateAt10s"]]
        late_cand = "0"
    elif multi:
        win10 = "MULTI_CONNECTION"
        at10_str = "NA"
        late_cand = "NA"
    else:
        win10 = "REACHED" if (tf & 64) else "SHORT_WINDOW"
        at10_str = _ST10_NAMES[d["lwS674StateAt10s"]]
        late_cand = "1" if (d["lwS674VideoCandMsgs"] > 0 and (tf & 64) and d["lwS674StateAt10s"] != 4) else "0"

    trace = "TRUNCATED" if d["trace666Lost"] else "COMPLETE"
    trigger = link666.REASONS[sent[0][1]] if sent else "NOT_OBSERVED"
    ready_delta = "NA"
    if sent and d["lwTFlags"] & 2 and d["lwTReadyMs"] <= d["lwTStartAtMs"]:
        ready_delta = d["lwTStartAtMs"] - d["lwTReadyMs"]
    return "\n".join((
        VERDICT,
        f"screen={screen} accepts={d['lwS674Accepts']} reconnects={d['lwS674Reconnects']} "
        f"concurrent={d['lwS674ConcurrentAccepts']} rxBytes={d['lwS674RxBytes']} "
        f"completeWire={d['lwS674CompleteWireBytes']} partial={d['lwS674PartialBytes']} "
        f"unclassified={d['lwS674UnclassifiedBytes']} decoded=NOT_MEASURED presented=NOT_MEASURED",
        f"screenMsgs keepalive={d['lwS674KeepaliveMsgs']} config={d['lwS674ConfigMsgs']} "
        f"videoCand={d['lwS674VideoCandMsgs']} emptyVideo={d['lwS674EmptyVideoMsgs']} "
        f"nonEmptyKeepalive={d['lwS674NonEmptyKeepaliveMsgs']} unknownOp={d['lwS674UnknownOpMsgs']}",
        f"screenState stopReason={_STOP_NAMES[d['lwS674StopReason']]} window10s={win10} "
        f"at10s={at10_str} lateCandidate={late_cand} "
        f"peerEof={d['lwS674PeerEofCount']} err={d['lwS674ErrCount']} oversize={d['lwS674OversizeCount']}",
        f"screenTime acceptMs={_fmt_rel(tf, 1, d['lwS674AcceptMs'])} "
        f"firstRxRelMs={_fmt_rel(tf, 2, d['lwS674FirstRxRelMs'])} "
        f"lastRxRelMs={_fmt_rel(tf, 4, d['lwS674LastRxRelMs'])} "
        f"firstCfgRelMs={_fmt_rel(tf, 8, d['lwS674FirstCfgRelMs'])} "
        f"firstCandRelMs={_fmt_rel(tf, 16, d['lwS674FirstCandRelMs'])} "
        f"stopRelMs={_fmt_rel(tf, 32, d['lwS674StopRelMs'])}",
        f"control setup1={d['lwN670Setup1Seen']} setup2={d['lwN670Setup2Seen']} record={d['lwN670RecordSeen']} "
        f"command={d['lwN670CommandSeen']} feedback={d['lwN670FeedbackSeen']} teardown={d['lwN670TeardownSeen']}",
        f"firstStartTrigger={trigger} readyToAttemptMs={ready_delta}",
        f"trace666={trace} polls={d['lwTPoll']} keptPolls={d['trace666Polls']} "
        f"omittedPolls={d['lwTPoll'] - d['trace666Polls']} lastKeptPollAtMs={last_poll if d['trace666Polls'] else 'NA'} "
        f"messages={d['lwTPollMsg']} timeouts={d['lwTPollTimeout']} errors={d['lwTPollError']}",
        f"usb inSubmits={d['lwTInSubmits']} rxBlocks={d['lwRxBlocks']} "
        f"legacyInTiming=UNRELIABLE rawMaxNoInMs={d['lwS645MaxNoIn']}",
        "cleanupFlags=OK wipeFlags=OK",
    ))
