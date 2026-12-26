"""Read-only 6.75 unified control/screen/USB-IN passive timeline checker.
Never certifies a decoded/rendered frame, never guesses partial op on old reports,
and never counts control-channel RST as a screen error.
"""
import re

if __package__:
    from . import link666, link668, report673, report674
else:
    import link666, link668, report673, report674

PREFIX = "CEProbe 6.75 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 timeline + screen-meta + full-duplex + p7b-keep + 60s / SD"
VERDICT = "SD675_TIMELINE_METADATA"

_CTRL_END_NAMES = {
    0: "NONE",
    1: "EOF",
    2: "RST",
    3: "ERR",
}

_PARTIAL_OP_NAMES = {
    0: "NONE",
    1: "HDR_UNDER_5",
    2: "VIDEO",
    3: "CONFIG",
    4: "KEEPALIVE",
    5: "OTHER",
}

_T675_ROWS = tuple(tuple(row.split()) for row in (
    "lwT675Flags lwT675Setup1Ms lwT675RecordMs lwT675Setup2Ms "
    "lwT675CtrlEndKind lwT675CtrlEndMs lwT675ScrPostCtrlEndBytes lwT675ScrMaxRxGapMs",
    "lwT675ScrAcceptMs lwT675ScrFirstCandMs lwT675ScrLastCandMs lwT675ScrLastRxMs "
    "lwT675ScrStopMs lwT675PartialOp lwT675PartialStartMs lwT675PartialExpected",
    "lwT675PartialReceived lwT675UsbInPending673 lwT675UsbInDoneCount lwT675UsbInDataCount "
    "lwT675UsbLastInDoneMs lwT675UsbLastInDataMs",
))

_ROWS = report674._ROWS[:-3] + _T675_ROWS + report674._ROWS[-3:]
_KEYS = frozenset(name for row in _ROWS for name in row)
_EVENT = re.compile(r"([PS])66 ([0-9]{1,10}) ([0-9]{1,5}) ([0-9]{1,5})")

_F_SETUP1 = 1 << 0
_F_RECORD = 1 << 1
_F_SETUP2 = 1 << 2
_F_CTRL_END = 1 << 3
_F_SCR_ACC = 1 << 4
_F_SCR_FIRST_CAND = 1 << 5
_F_SCR_LAST_CAND = 1 << 6
_F_SCR_LAST_RX = 1 << 7
_F_SCR_STOP = 1 << 8
_F_PARTIAL_START = 1 << 9
_F_USB_IN_DONE = 1 << 10
_F_USB_IN_DATA = 1 << 11
_F_SCR_POST_CTRL = 1 << 12
_F_USB_STOP_LATCHED = 1 << 13
_F_USB_STOP_DIRECT = 1 << 14
_F_USB_DONE_ON_STOP = 1 << 15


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
            _require(not in_trace and not line.lstrip().startswith(
                ("trace666", "trace668", "lwN670", "lwS674", "lwT675")), "unexpected-row")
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
    report674._validate_screen674(values)
    _validate_timeline675(values)
    return values, events, sent


def _validate_timeline675(d):
    f = d["lwT675Flags"]
    _require(f <= 0xffff, "t675-flags")

    ctrl_end_kind = d["lwT675CtrlEndKind"]
    _require(ctrl_end_kind in _CTRL_END_NAMES, "t675-ctrl-end-kind")
    _require(bool(f & _F_CTRL_END) == (ctrl_end_kind != 0), "t675-ctrl-end-flag")
    if not (f & _F_CTRL_END):
        _require(d["lwT675CtrlEndMs"] == 0 and d["lwT675ScrPostCtrlEndBytes"] == 0 and
                 not (f & _F_SCR_POST_CTRL), "t675-no-ctrl-end-nonzero")

    _require(bool(f & _F_SETUP1) == (d["lwN670Setup1Seen"] > 0), "t675-setup1-flag")
    _require(bool(f & _F_RECORD) == (d["lwN670RecordSeen"] > 0), "t675-record-flag")
    _require(bool(f & _F_SETUP2) == (d["lwN670Setup2Seen"] > 0), "t675-setup2-flag")
    if not (f & _F_SETUP1):
        _require(d["lwT675Setup1Ms"] == 0, "t675-setup1-nonzero")
    if not (f & _F_RECORD):
        _require(d["lwT675RecordMs"] == 0, "t675-record-nonzero")
    if not (f & _F_SETUP2):
        _require(d["lwT675Setup2Ms"] == 0, "t675-setup2-nonzero")

    post_bytes = d["lwT675ScrPostCtrlEndBytes"]
    _require(bool(f & _F_SCR_POST_CTRL) == (post_bytes > 0), "t675-post-ctrl-flag")
    _require(post_bytes <= d["lwS674RxBytes"], "t675-post-ctrl-exceeds-rx")

    accepts = d["lwS674Accepts"]
    rx = d["lwS674RxBytes"]
    vid = d["lwS674VideoCandMsgs"]
    pkind = d["lwS674PartialKind"]
    pop = d["lwT675PartialOp"]
    _require(pop in _PARTIAL_OP_NAMES, "t675-partial-op")

    if accepts == 0:
        _require(
            not (f & (_F_SCR_ACC | _F_SCR_FIRST_CAND | _F_SCR_LAST_CAND |
                      _F_SCR_LAST_RX | _F_SCR_STOP | _F_PARTIAL_START | _F_SCR_POST_CTRL)) and
            d["lwT675ScrAcceptMs"] == 0 and d["lwT675ScrFirstCandMs"] == 0 and
            d["lwT675ScrLastCandMs"] == 0 and d["lwT675ScrLastRxMs"] == 0 and
            d["lwT675ScrStopMs"] == 0 and d["lwT675ScrMaxRxGapMs"] == 0 and
            pop == 0 and d["lwT675PartialStartMs"] == 0 and
            d["lwT675PartialExpected"] == 0 and d["lwT675PartialReceived"] == 0,
            "t675-zero-accept-inconsistent",
        )
    else:
        _require(bool(f & _F_SCR_ACC) and bool(f & _F_SCR_STOP), "t675-scr-acc-stop-flag")
        _require((rx > 0) == bool(f & _F_SCR_LAST_RX), "t675-scr-last-rx-flag")
        _require((vid > 0) == bool(f & _F_SCR_FIRST_CAND) == bool(f & _F_SCR_LAST_CAND),
                 "t675-scr-cand-flag")
        if rx == 0:
            _require(d["lwT675ScrLastRxMs"] == 0 and d["lwT675ScrMaxRxGapMs"] == 0,
                     "t675-no-rx-nonzero")
        if vid == 0:
            _require(d["lwT675ScrFirstCandMs"] == 0 and d["lwT675ScrLastCandMs"] == 0,
                     "t675-no-cand-nonzero")
        else:
            _require(d["lwT675ScrFirstCandMs"] <= d["lwT675ScrLastCandMs"] <= d["lwT675ScrLastRxMs"],
                     "t675-cand-order")
        multi = d["lwS674Reconnects"] > 0 or d["lwS674ConcurrentAccepts"] > 0
        if not multi:
            _require(d["lwT675ScrAcceptMs"] <= d["lwT675ScrStopMs"], "t675-scr-acc-stop-order")
            _require(d["lwT675ScrStopMs"] - d["lwT675ScrAcceptMs"] == d["lwS674StopRelMs"],
                     "t675-scr-stop-rel-mismatch")
            if rx > 0:
                _require(d["lwT675ScrAcceptMs"] <= d["lwT675ScrLastRxMs"] <= d["lwT675ScrStopMs"],
                         "t675-scr-rx-order")
                _require(d["lwT675ScrLastRxMs"] - d["lwT675ScrAcceptMs"] == d["lwS674LastRxRelMs"],
                         "t675-scr-last-rx-rel-mismatch")
                rx_span = d["lwS674LastRxRelMs"] - d["lwS674FirstRxRelMs"]
                _require(d["lwT675ScrMaxRxGapMs"] <= rx_span, "t675-max-gap-exceeds-rx-span")
        elif rx > 0:
            _require(d["lwT675ScrAcceptMs"] <= d["lwT675ScrLastRxMs"], "t675-multi-rx-order")
            _require(d["lwT675ScrMaxRxGapMs"] <= d["lwT675ScrLastRxMs"] - d["lwT675ScrAcceptMs"],
                     "t675-multi-max-gap-exceeds-span")

        if (f & _F_CTRL_END) and (f & _F_SCR_LAST_RX):
            ctrl_ms = d["lwT675CtrlEndMs"]
            last_rx_ms = d["lwT675ScrLastRxMs"]
            if post_bytes > 0:
                _require(ctrl_ms <= last_rx_ms, "t675-post-ctrl-after-last-rx")
            elif ctrl_ms < last_rx_ms:
                _require(False, "t675-ctrl-end-before-last-rx-no-post-bytes")

        _require((pkind == 0) == (pop == 0) == (not bool(f & _F_PARTIAL_START)),
                 "t675-partial-presence")
        if pkind == 0:
            _require(d["lwT675PartialStartMs"] == 0 and d["lwT675PartialExpected"] == 0 and
                     d["lwT675PartialReceived"] == 0, "t675-partial-none-nonzero")
        elif pkind == 1:
            _require(d["lwT675PartialExpected"] == 128 and
                     d["lwT675PartialReceived"] == d["lwS674PartialHdrBytes"],
                     "t675-partial-hdr-mismatch")
            _require((pop == 1) == (d["lwS674PartialHdrBytes"] < 5), "t675-partial-hdr-op")
            _require(d["lwT675PartialStartMs"] <= d["lwT675ScrLastRxMs"], "t675-partial-start-order")
        else:
            _require(pop in (2, 3, 4, 5), "t675-partial-body-op")
            _require(d["lwT675PartialExpected"] == d["lwS674PartialExpected"] and
                     d["lwT675PartialReceived"] == d["lwS674PartialBodyBytes"],
                     "t675-partial-body-mismatch")
            _require(d["lwT675PartialStartMs"] <= d["lwT675ScrLastRxMs"], "t675-partial-start-order")

    _require(d["lwT675UsbInPending673"] in (0, 1), "t675-usb-pending")
    done_cnt = d["lwT675UsbInDoneCount"]
    data_cnt = d["lwT675UsbInDataCount"]
    _require(data_cnt <= done_cnt, "t675-usb-count-order")
    _require((done_cnt > 0) == bool(f & _F_USB_IN_DONE), "t675-usb-done-flag")
    _require((data_cnt > 0) == bool(f & _F_USB_IN_DATA), "t675-usb-data-flag")
    if f & _F_USB_STOP_DIRECT:
        _require(bool(f & _F_USB_STOP_LATCHED), "t675-usb-direct-without-latch")
    if f & _F_USB_DONE_ON_STOP:
        _require(done_cnt > 0 and bool(f & _F_USB_STOP_LATCHED), "t675-usb-done-on-stop-inconsistent")
    if done_cnt == 0:
        _require(d["lwT675UsbLastInDoneMs"] == 0, "t675-usb-done-nonzero")
    if data_cnt == 0:
        _require(d["lwT675UsbLastInDataMs"] == 0, "t675-usb-data-nonzero")
    else:
        _require(d["lwT675UsbLastInDataMs"] <= d["lwT675UsbLastInDoneMs"], "t675-usb-time-order")


def _fmt_flag(flags, bit, value):
    return str(value) if (flags & bit) else "NA"


def summary(lines, lab_fields, *, details=False):
    """Explicitly limited to 6.75 passive unified timeline + screen metadata."""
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
        return "SD675_INCONSISTENT" + ("\nreason=" + str(exc) if details else "")
    if (d["RuleAbsent"], d["cleanupCode"], d["dllRemoved"]) != (1, 0, 1):
        return "CLEANUP"
    if (d["wipe46"], d["dllWiped"], d["preWiped"]) != (1, 1, 1):
        return "WIPE"
    if not details:
        return VERDICT

    screen = report674.classify_screen(d)
    tf = d["lwS674TimeFlags"]
    f = d["lwT675Flags"]
    multi = d["lwS674Reconnects"] > 0 or d["lwS674ConcurrentAccepts"] > 0
    if d["lwS674Accepts"] == 0:
        win10 = "NO_ACCEPT"
        at10_str = report674._ST10_NAMES[d["lwS674StateAt10s"]]
        late_cand = "0"
    elif multi:
        win10 = "MULTI_CONNECTION"
        at10_str = "NA"
        late_cand = "NA"
    else:
        win10 = "REACHED" if (tf & 64) else "SHORT_WINDOW"
        at10_str = report674._ST10_NAMES[d["lwS674StateAt10s"]]
        late_cand = "1" if (d["lwS674VideoCandMsgs"] > 0 and (tf & 64) and d["lwS674StateAt10s"] != 4) else "0"

    trace = "TRUNCATED" if d["trace666Lost"] else "COMPLETE"
    trigger = link666.REASONS[sent[0][1]] if sent else "NOT_OBSERVED"
    ready_delta = "NA"
    if sent and d["lwTFlags"] & 2 and d["lwTReadyMs"] <= d["lwTStartAtMs"]:
        ready_delta = d["lwTStartAtMs"] - d["lwTReadyMs"]

    p_missing = d["lwT675PartialExpected"] - d["lwT675PartialReceived"] if d["lwT675PartialOp"] else 0

    return "\n".join((
        VERDICT,
        f"screen={screen} accepts={d['lwS674Accepts']} reconnects={d['lwS674Reconnects']} "
        f"concurrent={d['lwS674ConcurrentAccepts']} rxBytes={d['lwS674RxBytes']} "
        f"completeWire={d['lwS674CompleteWireBytes']} partial={d['lwS674PartialBytes']} "
        f"unclassified={d['lwS674UnclassifiedBytes']} decoded=NOT_MEASURED presented=NOT_MEASURED",
        f"screenMsgs keepalive={d['lwS674KeepaliveMsgs']} config={d['lwS674ConfigMsgs']} "
        f"videoCand={d['lwS674VideoCandMsgs']} emptyVideo={d['lwS674EmptyVideoMsgs']} "
        f"nonEmptyKeepalive={d['lwS674NonEmptyKeepaliveMsgs']} unknownOp={d['lwS674UnknownOpMsgs']}",
        f"screenState stopReason={report674._STOP_NAMES[d['lwS674StopReason']]} window10s={win10} "
        f"at10s={at10_str} lateCandidate={late_cand} "
        f"peerEof={d['lwS674PeerEofCount']} err={d['lwS674ErrCount']} oversize={d['lwS674OversizeCount']}",
        f"screenTime acceptMs={report674._fmt_rel(tf, 1, d['lwS674AcceptMs'])} "
        f"firstRxRelMs={report674._fmt_rel(tf, 2, d['lwS674FirstRxRelMs'])} "
        f"lastRxRelMs={report674._fmt_rel(tf, 4, d['lwS674LastRxRelMs'])} "
        f"firstCfgRelMs={report674._fmt_rel(tf, 8, d['lwS674FirstCfgRelMs'])} "
        f"firstCandRelMs={report674._fmt_rel(tf, 16, d['lwS674FirstCandRelMs'])} "
        f"stopRelMs={report674._fmt_rel(tf, 32, d['lwS674StopRelMs'])}",
        f"timeline675 setup1Ms={_fmt_flag(f, _F_SETUP1, d['lwT675Setup1Ms'])} "
        f"recordMs={_fmt_flag(f, _F_RECORD, d['lwT675RecordMs'])} "
        f"setup2Ms={_fmt_flag(f, _F_SETUP2, d['lwT675Setup2Ms'])} "
        f"ctrlEnd={_CTRL_END_NAMES[d['lwT675CtrlEndKind']]} "
        f"ctrlEndMs={_fmt_flag(f, _F_CTRL_END, d['lwT675CtrlEndMs'])} "
        f"scrAcceptMs={_fmt_flag(f, _F_SCR_ACC, d['lwT675ScrAcceptMs'])} "
        f"scrFirstCandMs={_fmt_flag(f, _F_SCR_FIRST_CAND, d['lwT675ScrFirstCandMs'])} "
        f"scrLastCandMs={_fmt_flag(f, _F_SCR_LAST_CAND, d['lwT675ScrLastCandMs'])} "
        f"scrLastRxMs={_fmt_flag(f, _F_SCR_LAST_RX, d['lwT675ScrLastRxMs'])} "
        f"scrStopMs={_fmt_flag(f, _F_SCR_STOP, d['lwT675ScrStopMs'])} "
        f"scrPostCtrlEndBytes={d['lwT675ScrPostCtrlEndBytes']} "
        f"scrMaxRxGapMs={d['lwT675ScrMaxRxGapMs']}",
        f"partial675 op={_PARTIAL_OP_NAMES[d['lwT675PartialOp']]} "
        f"startMs={_fmt_flag(f, _F_PARTIAL_START, d['lwT675PartialStartMs'])} "
        f"received={d['lwT675PartialReceived']} expected={d['lwT675PartialExpected']} "
        f"missing={p_missing}",
        f"usbIn675 pending={d['lwT675UsbInPending673']} "
        f"stopLatch={'DIRECT_ABORT' if (f & _F_USB_STOP_DIRECT) else ('NORMAL' if (f & _F_USB_STOP_LATCHED) else 'NONE')} "
        f"doneOnStop={1 if (f & _F_USB_DONE_ON_STOP) else 0} "
        f"doneCount={d['lwT675UsbInDoneCount']} dataCount={d['lwT675UsbInDataCount']} "
        f"lastDoneMs={_fmt_flag(f, _F_USB_IN_DONE, d['lwT675UsbLastInDoneMs'])} "
        f"lastDataMs={_fmt_flag(f, _F_USB_IN_DATA, d['lwT675UsbLastInDataMs'])}",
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
