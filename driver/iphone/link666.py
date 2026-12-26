"""SD 6.66 startup trace. Decode counters and event metadata, never message bodies."""
import re

if __package__:
    from . import link661
else:
    import link661

MAX_POLLS = 240
MAX_SENDS = MAX_POLLS + 3
REASONS = {1: "IN_ARMED", 2: "TIMER_6S", 3: "TIMER_15S",
           4: "RX_4300", 5: "FALLBACK_1S"}
POLL_STATUS = {2: "timeout", 3: "format", 4: "io", 5: "stop"}
_HEAD = re.compile(r"trace666Polls=([0-9]{1,3}) trace666Sends=([0-9]{1,3}) trace666Lost=([0-9]{1,10})")
_EVENT = re.compile(r"([PS])66 ([0-9]{1,10}) ([0-9]{1,5}) ([0-9]{1,5})")
_PRE = re.compile(r"postMsg([0-9]{1,2}) kind=([0-9]{1,5}) len=([0-9]{1,5})")
_PREFIX = re.compile(r"startMsg([0-9]{1,2}) kind=([0-9]{1,5}) len=([0-9]{1,5})")
_SCALARS = {"postSeqCount", "startResult", "startIO", "startSeqCount", "ncmFirstStartMs",
            "ncmStartCount", "ncmStartAgainMs"}


def _check(value, reason):
    if not value:
        raise ValueError(reason)


def _decode(lines):
    """Reject partial, duplicated, reordered or contradictory records."""
    counts, rows, pre, prefix, d = None, [], [], [], {}
    for line in lines:
        clean = line.lstrip()
        if clean.startswith("trace666"):
            match = _HEAD.fullmatch(line)
            _check(match and counts is None and not rows, "trace header")
            counts = tuple(map(int, match.groups()))
        elif clean.startswith(("P66", "S66")):
            match = _EVENT.fullmatch(line)
            _check(match and counts and len(rows) < MAX_POLLS + MAX_SENDS, "trace row")
            rows.append((match[1], *map(int, match.groups()[1:])))
        elif clean.startswith(("postMsg", "startMsg")):
            is_pre = clean.startswith("postMsg")
            seq = pre if is_pre else prefix
            m = (_PRE if is_pre else _PREFIX).fullmatch(line)
            _check(m and int(m[1]) == len(seq) and int(m[2]) <= 65535 and
                   6 <= int(m[3]) <= 65535, "control sequence")
            seq.append((int(m[2]), int(m[3])))
        else:
            for token in line.split():
                k, eq, v = token.partition("=")
                if k.startswith("lw") or k in _SCALARS:
                    _check(eq and k not in d and v.isascii() and v.isdecimal() and
                           len(v) <= 10 and int(v) <= 0xffffffff, "metadata field")
                    d[k] = int(v)

    _check(counts and not counts[2] and counts[0] <= MAX_POLLS and
           counts[1] <= MAX_SENDS and len(rows) == counts[0]+counts[1], "lost trace")
    _check(len(pre) == d["postSeqCount"] <= 16, "pre-start sequence")
    messages, sends, timers = [], [], set()
    timeouts = errors = retry_ok = last_ok = 0
    prev, last_at = None, 0
    for op, at, a, b in rows:
        _check(last_at <= at <= 0xffffffff, "event clock")
        last_at = at
        if op == "P":
            if b:
                _check(a <= 65535 and 6 <= b <= 65535, "CSM metadata")
                messages.append((at, a, b))
            else:
                _check(a in POLL_STATUS, "poll status")
                timeouts += int(a == 2)
                errors += int(a != 2)
        else:
            _check(a in REASONS and b <= 31, "send reason or result")
            if not sends:
                _check(a == (1 if d["lwS645Armed"] else 5) and
                       d["lwTStartAtMs"] == at == d["ncmFirstStartMs"], "first send")
                _check(d["startResult"] == (1 if not b else 2 if b == 4 else 3),
                       "first send result")
            else:
                _check(sends[0][2] == 0 and retry_ok < 3, "retry budget")
                if a == 4:
                    _check(prev and prev[0] == "P" and prev[2] == 0x4300 and prev[3],
                           "availability trigger")
                else:
                    _check(a in (2, 3) and a not in timers and retry_ok < 2 and
                           (a == 2 or 2 in timers) and
                           at - d["lwTStartDoneMs"] >= (6000 if a == 2 else 15000),
                           "timer trigger")
                    timers.add(a)
                if not b:
                    retry_ok += 1
                    last_ok = at
            sends.append((at, a, b))
        prev = (op, at, a, b)

    _check((len(messages)+timeouts+errors, len(sends)) == counts[:2], "event counts")
    _check((counts[0], len(messages), timeouts, errors) ==
           tuple(d[k] for k in ("lwTPoll", "lwTPollMsg", "lwTPollTimeout", "lwTPollError")),
           "control counts")
    _check(bool(sends) == bool(d["lwTFlags"] & 4) == bool(d["lwTFlags"] & 8)
           and (not sends or d["lwTStartDoneMs"] >= sends[0][0]), "start flags")
    # startIO holds the most recent nonzero send result, even after recovery.
    last_error = next((rc for _, _, rc in reversed(sends) if rc), 0)
    _check(last_error == min(31, d["startIO"]), "last send error")
    _check(retry_ok == d["lwStartRetry"] and d["ncmStartCount"] == int(bool(sends))+retry_ok
           and d["ncmStartAgainMs"] == last_ok, "retry result")
    _check(len(prefix) == d["startSeqCount"] == d["lwTPollStored"] == min(4, len(messages))
           and len(messages)-len(prefix) == d["lwTPollMore"], "prefix count")
    for i in range(4):
        original = tuple(d[f"lwTCtl{i}{suffix}"] for suffix in ("Ms", "Kind", "Len"))
        if i < len(prefix):
            _check(original == messages[i] and prefix[i] == original[1:], "prefix mismatch")
        else:
            _check(not any(original), "unused slot")
    return d, rows, pre, messages, sends


def trace_error(lines):
    try:
        _decode(lines)
    except KeyError:
        return "missing counters"
    except ValueError as exc:
        return str(exc)
    return ""


def consistent(lines):
    return not trace_error(lines)


def _stage(d):
    if not (d["lwTFlags"] & 4):
        return "NOT_STARTED"
    if d["startResult"] != 1:
        return "START_WRITE_FAILED"
    if d["lwErr"] or d["lwErrors"]:
        return "TRANSPORT_ERROR"
    if not d["lwSyn7000"]:
        return "NO_SYN"
    if not d["lwAccepted"]:
        return "SYN_NO_ACCEPT"
    if not d["lwBytes"]:
        if d["lwN652PaySeg"]:
            return "PAYLOAD_SEEN_NO_APP"
        return link661.boundary_stage(d)
    if d["lwN649M4Sent"] and not d["lwN649M5Seen"]:
        return "SETUP_M4_NO_M5"
    return "APP_DELIVERED"


def analyze(text):
    """Time zero = first actual start write, not a control read or the USB pump."""
    lines = text.lstrip("\ufeff").strip().splitlines()
    _check(lines and lines[0].startswith(("CEProbe 6.66 / ", "CEProbe 6.67 / ",
                                         "CEProbe 6.68 / ")) and lines[-1] == "[END]"
           and lines.count("[END]") == 1 and sum(l.lstrip().startswith("CEProbe ") for l in lines)==1,
           "not one complete 6.66 report")
    d, rows, pre, messages, sends = _decode(lines)
    zero = d["lwTStartAtMs"] if sends else 0
    events = []

    def note(at, label):
        events.append((at-zero, label))

    for i, (kind, size) in enumerate(pre):
        note(d[f"lwTPre{i}Ms"], f"pre#{i+1}=0x{kind:04X}/{size}B")
    for bit, key in ((1,"Ready"), (5,"In"), (3,"StartDone"), (12,"Syn"),
                     (13,"Sa"), (14,"Accepted"), (15,"Data"), (16,"Closed")):
        if d["lwTFlags"] & (1 << bit):
            note(d["lwT"+key+"Ms"], key)
    pump = d["lwTPumpMs"]
    if d["lwN660First6"]:
        note(pump+d["lwN660First6Ms"], "IPv6")
    for i in range(2):
        k = f"lw61Ns{i}"
        if d[k+"F"] & link661.N661_SEEN:
            note(pump+d[k+"Ms"], f"NS{i}")
        if d[k+"F"] & link661.N661_NA_USB_OK:
            note(pump+d[k+"NaMs"], f"NA{i}/USB")
    if d["lwN652PaySeg"]:
        note(pump+d["lwN652FirstPayMs"], "FirstPayload")
    msg = attempt = 0
    for op, at, code, val in rows:
        if op == "S":
            attempt += 1
            result = "OK" if val == 0 else "ERR_OTHER" if val == 31 else f"ERR{val}"
            note(at, f"TX#{attempt}=0x4301/{REASONS[code]}/{result}")
        elif val:
            msg += 1
            note(at, f"RX#{msg}=0x{code:04X}/{val}B")
        elif code != 2:
            note(at, "poll/"+POLL_STATUS[code])
    events.sort(key=lambda e: e[0])  # Stable, including same-tick RX -> TX.
    return dict(stage=_stage(d), base="sinceStartMs" if sends else "sincePostMs",
                timeline=events, polls=d["lwTPoll"], timeouts=d["lwTPollTimeout"],
                errors=d["lwTPollError"], retries=d["lwStartRetry"],
                control=[(t-zero, k, n) for t, k, n in messages],
                sends=[(t-zero, REASONS[r], rc) for t, r, rc in sends])


def details(text):
    a = analyze(text)
    return (f"start666 stage={a['stage']} polls={a['polls']} messages={len(a['control'])} "
            f"timeouts={a['timeouts']} errors={a['errors']} attempts={len(a['sends'])} "
            f"retriesOK={a['retries']} lost=0\n{a['base']} " +
            " | ".join(f"{t:+d}:{name}" for t, name in a["timeline"]))
