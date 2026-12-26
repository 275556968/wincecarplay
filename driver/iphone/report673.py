"""Read-only 6.73 screen/USB counters. Never certify a session or a rendered frame."""
import re

if __package__:
    from . import link666, link668
else:
    import link666, link668

PREFIX = "CEProbe 6.73 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 full-duplex + no-abort + p7b-keep + 60s / SD"
VERDICT = "SD673_METADATA_ONLY"

# Ordered rows from watch20.h, trace666_report.h, trace668_report.h and screen12.h.
# Other sections are not assessed. Never substitute a zero for a missing counter.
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
            _require(not in_trace and not line.lstrip().startswith(("trace666", "trace668", "lwN670")),
                     "unexpected-row")
            continue
        _require(row < len(_ROWS) and names == _ROWS[row] and line == line.lstrip(), "counter-row")
        for key, _, val in tokens:
            _require(val.isascii() and val.isdecimal() and len(val) <= 10 and int(val) <= 0xffffffff,
                     "counter-value")
            values[key] = int(val)
        row += 1
    _require(row == len(_ROWS), "missing-row")
    _require(not values["lwN670ScrRxBytes"] or values["lwN670ScrAccepted"], "bytes-without-accept")
    attempts = values["trace668Starts"] + values["trace668Lost"]
    _require(len(starts) == values["trace668Starts"] == min(link668.MAX_STARTS, attempts), "start-count")
    sent = [(at, reason, rc) for op, at, reason, rc in events if op == "S"]
    _require(starts == sent[:len(starts)], "start-snapshot")
    _require(bool(values["lwTFlags"] & 4) == bool(sent) and
             (not sent or sent[0][0] == values["lwTStartAtMs"]), "start-clock")
    return values, events, sent


def _poll_trace(d, events):
    """A 50 ms polling loop can outgrow the legacy 240-entry trace, not its totals."""
    total, kept, sends = d["lwTPoll"], d["trace666Polls"], d["trace666Sends"]
    _require(kept == min(total, link666.MAX_POLLS) and sends <= link666.MAX_SENDS, "trace-capacity")
    # The shared lost counter includes both arrays. A68 counts start attempts independently.
    attempts = d["trace668Starts"] + d["trace668Lost"]
    _require(sends == min(attempts, link666.MAX_SENDS), "trace-sends")
    _require(d["trace666Lost"] == total - kept + attempts - sends, "trace-loss")
    expected = (d["lwTPollMsg"], d["lwTPollTimeout"], d["lwTPollError"])
    _require(sum(expected) == total, "poll-total")
    _require(d["lwTPollStored"] == min(4, expected[0]) and
             d["lwTPollStored"] + d["lwTPollMore"] == expected[0], "poll-storage")
    counts = [0, 0, 0]
    last_at = last_poll = 0
    for op, at, code, size in events:
        _require(last_at <= at <= 0xffffffff, "trace-clock")
        last_at = at
        if op == "S":
            _require(code in link666.REASONS and size <= 31, "send-status")
            continue
        last_poll = at
        if size:
            _require(code <= 65535 and 6 <= size <= 65535, "poll-message")
            counts[0] += 1
        else:
            _require(code in link666.POLL_STATUS, "poll-status")
            counts[1 if code == 2 else 2] += 1
    _require(sum(counts) == kept and len(events) == kept + sends, "trace-count")
    _require(all(n <= maximum for n, maximum in zip(counts, expected)), "trace-prefix")
    return last_poll


def summary(lines, lab_fields, *, details=False):
    """Explicitly limited to the selected metadata; callers first apply the common leak guard."""
    if not lines or lines[0] != HEADER:
        return "WRONG_VERSION"
    if any(line.lstrip().startswith("CEProbe ") for line in lines[1:]) or any(
            token.partition("=")[0] in lab_fields for line in lines for token in line.split() if "=" in token):
        return "MIXED_REPORT"
    if lines[-1] != "[END]" or sum(line.strip() == "[END]" for line in lines) != 1:
        return "INCOMPLETE"
    try:
        d, events, sent = _counters(lines)
        last_poll = _poll_trace(d, events)
    except ValueError as exc:
        return "SD673_INCONSISTENT" + ("\nreason=" + str(exc) if details else "")
    if (d["RuleAbsent"], d["cleanupCode"], d["dllRemoved"]) != (1, 0, 1):
        return "CLEANUP"
    if (d["wipe46"], d["dllWiped"], d["preWiped"]) != (1, 1, 1):
        return "WIPE"
    if not details:
        return VERDICT
    accepted, rx = d["lwN670ScrAccepted"], d["lwN670ScrRxBytes"]
    screen = "BYTES_ONLY" if rx else "ACCEPTED_NO_BYTES" if accepted else "NO_ACCEPT"
    trace = "TRUNCATED" if d["trace666Lost"] else "COMPLETE"
    trigger = link666.REASONS[sent[0][1]] if sent else "NOT_OBSERVED"
    ready_delta = "NA"
    if sent and d["lwTFlags"] & 2 and d["lwTReadyMs"] <= d["lwTStartAtMs"]:
        ready_delta = d["lwTStartAtMs"] - d["lwTReadyMs"]
    # In NET673 the pump uses inPending673; stats633(92) still samples pending && !writing.
    return "\n".join((
        VERDICT,
        f"screen={screen} accepts={accepted} rxBytes={rx} "
        "completeFrame=NOT_MEASURED decoded=NOT_MEASURED presented=NOT_MEASURED",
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
