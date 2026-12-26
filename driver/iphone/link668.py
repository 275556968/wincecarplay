"""SD 6.68 startup-state snapshots and neighbor-state transitions."""
import re

if __package__:
    from . import link666
else:
    import link666

MAX_STARTS = 4
MAX_ND = 8
A_FIELDS = (
    "at", "reason", "rc", "ready", "netState", "ndState", "ndSeen", "ndQueued",
    "phone", "rxBlocks", "frIPv6", "frTCP", "syn", "accepted", "bytes",
    "queued", "submitted", "full", "nsFull", "naFull", "failures", "inPending",
    "pollMsg", "pollTimeout", "pollError", "lastCtrlMs",
)
N_FIELDS = ("at", "state", "queued")
ND_STATES = {0: "NONE", 1: "INCOMPLETE", 2: "REACHABLE", 3: "STALE",
             4: "DELAY", 5: "PROBE", 6: "OTHER"}
_HEAD = re.compile(
    r"trace668Starts=([0-9]{1,3}) trace668Lost=([0-9]{1,10}) "
    r"trace668LastCtrlAt=([0-9]{1,10}) trace668Nd=([0-9]{1,3}) "
    r"trace668NdLost=([0-9]{1,10})"
)
_SEND = re.compile(r"S66 ([0-9]{1,10}) ([1-5]) ([0-9]{1,10})")
_POLL = re.compile(r"P66 ([0-9]{1,10}) ([0-9]{1,5}) ([0-9]{1,5})")


def _check(value, reason):
    if not value:
        raise ValueError(reason)


def _row(line, prefix, names):
    _check(line.startswith(prefix), "row prefix")
    actual = tuple(part.split("=", 1)[0] for part in line.split()[1:])
    _check(actual == names, "row fields")
    data = {}
    for part in line.split()[1:]:
        key, val = part.split("=", 1)
        _check(val.isascii() and val.isdecimal() and len(val) <= 10 and int(val) <= 0xffffffff,
               "row value")
        data[key] = int(val)
    return data


def _decode(lines, lw):
    heads = [line for line in lines if line.startswith("trace668Starts=")]
    _check(len(heads) == 1, "header count")
    match = _HEAD.fullmatch(heads[0])
    _check(match, "header shape")
    starts, lost, last_ctrl, nd_count, nd_lost = map(int, match.groups())
    _check(starts <= MAX_STARTS and lost == 0, "start bound")
    _check(nd_count <= MAX_ND and nd_lost == 0, "nd bound")
    attempts = [_row(line, "A68 ", A_FIELDS) for line in lines if line.startswith("A68 ")]
    nd = [_row(line, "N68 ", N_FIELDS) for line in lines if line.startswith("N68 ")]
    _check(len(attempts) == starts and len(nd) == nd_count, "row count")
    send = []
    messages = []
    for line in lines:
        m = _SEND.fullmatch(line)
        if m:
            send.append(tuple(map(int, m.groups())))
        m = _POLL.fullmatch(line)
        if m:
            at, kind, length = map(int, m.groups())
            if length:
                messages.append(at)
    _check(len(send) == starts, "trace666 send count")
    for a, s in zip(attempts, send):
        _check((a["at"], a["reason"], a["rc"]) == s, "trace666 snapshot mismatch")
        _check(a["ready"] <= 15 and a["reason"] in link666.REASONS and
               a["netState"] <= 2 and a["ndState"] <= 6, "state value")
        _check(a["inPending"] <= 1, "in pending")
        _check(a["pollMsg"] + a["pollTimeout"] + a["pollError"] <= 0xffffffff, "poll total")
    _check(last_ctrl == (messages[-1] if messages else 0), "last control time")
    prev = 0
    for row in nd:
        _check(prev <= row["at"] <= 0xffffffff and row["state"] <= 6 and
               row["queued"] <= 1, "nd row")
        prev = row["at"]
    return {
        "starts": starts, "lost": lost, "lastCtrl": last_ctrl,
        "ndCount": nd_count, "ndLost": nd_lost,
        "attempts": attempts, "nd": nd, "lw": lw,
    }


def _lw_fields(lines):
    result = {}
    for line in lines:
        for tok in line.split():
            if not tok.startswith("lw") or "=" not in tok:
                continue
            key, val = tok.split("=", 1)
            if val.isascii() and val.isdecimal():
                result[key] = int(val)
    return result


def trace_error(lines):
    try:
        _decode(lines, _lw_fields(lines))
    except ValueError as exc:
        return str(exc)
    return ""


def consistent(lines):
    return not trace_error(lines)


def details(text):
    lines = text.lstrip("\ufeff").strip().splitlines()
    lw = _lw_fields(lines)
    try:
        d = _decode(lines, lw)
    except ValueError as exc:
        return "startup668 invalid: " + str(exc)
    start = lw.get("lwTStartAtMs", 0)

    def rel(value):
        if not value:
            return "-"
        return f"+{value - start}" if value >= start else f"{value - start}"

    out = [f"startup668 attempts={d['starts']} lost=0 nd={d['ndCount']} "
           f"lastCtrl={rel(d['lastCtrl'])}"]
    for a in d["attempts"]:
        out.append(
            f"A68[{rel(a['at'])}] {link666.REASONS[a['reason']]} rc={a['rc']} "
            f"ready={a['ready']} net={a['netState']} nd={a['ndState']}/"
            f"seen=0x{a['ndSeen']:x}/q{a['ndQueued']} phone={a['phone']} "
            f"rx={a['rxBlocks']} fr6={a['frIPv6']} frT={a['frTCP']} "
            f"syn={a['syn']} accept={a['accepted']} bytes={a['bytes']} "
            f"usb={a['queued']}/{a['submitted']}/{a['full']} "
            f"ndOut={a['nsFull']}/{a['naFull']} fail={a['failures']} inPend={a['inPending']} "
            f"poll={a['pollMsg']}/{a['pollTimeout']}/{a['pollError']} "
            f"lastCtrl={rel(a['lastCtrlMs'])}"
        )
    for row in d["nd"]:
        out.append(
            f"N68[{rel(row['at'])}]={ND_STATES[row['state']]}(q{row['queued']})"
        )
    return "\n".join(out)
