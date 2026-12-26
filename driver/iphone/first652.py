"""Numeric-only schema and consistency checks for the 6.52 receiver report."""

PREFIX = "lwN652"
ROWS = tuple(tuple(PREFIX + key for key in row.split()) for row in (
    "Short OtherAddr OtherPort BadHeader Empty PaySeg PayBytes PayMatch FirstPayMs FirstPayLen LastTargetMs",
    "PostTarget PostElse PostSyn PostUnmatched PostPay Fin Rst OtherPay LastOtherMs",
    "AcceptMs RecvCalls RecvBytes FirstRecvMs FirstRecvLen LastRecvMs PeerClose Lost StateMask StateChanges PeakActive LastStateMs LastStateMask",
))
FIELDS = tuple(key for row in ROWS for key in row)


def collect(lines, row):
    """Reject unknown/duplicate/truncated fields instead of defaulting to zero."""
    values = {}
    for fields in ROWS:
        group = row(fields[0])
        if group.keys() != set(fields):
            return None
        source = next(line for line in lines if line.startswith(fields[0] + "="))
        if len(source.split()) != len(fields):
            return None
        values.update(group)
    return values


def consistent(d):
    """Cross-check IPv6 demux, endpoint payload, stack state and app delivery.

    A callback need not correspond 1:1 to a wire segment. The statistics include
    repeats and out-of-order input before lwIP, and accepted bytes after lwIP.
    """
    v = {k[len(PREFIX):]: d[k] for k in FIELDS}
    target = d["lwTDst7000"]
    other = v["Short"] + v["OtherAddr"] + v["OtherPort"]
    payload, wire = v["PaySeg"], v["PayBytes"]
    calls, app = v["RecvCalls"], v["RecvBytes"]
    accept, pump = d["lwAccepted"], d["lwTPumpMs"]
    if (other + target != d["lwFrTCP"] + d["lwFrExtTCP"]
            or target + v["OtherPort"] != d["lwTDstTCP"]
            or v["BadHeader"] + v["Empty"] + payload != target
            or v["OtherPay"] > v["OtherAddr"] + v["OtherPort"]
            or v["PostTarget"] > target or v["PostElse"] > other
            or max(v["PostSyn"], v["PostUnmatched"], v["PostPay"]) > v["PostTarget"]
            or max(v["Fin"], v["Rst"], v["PostSyn"], v["PostUnmatched"]) > target-v["BadHeader"]
            or max(v["PayMatch"], v["PostPay"]) > payload):
        return False
    maximum = d["lwN648TcpMaxPay"]
    if (not payload and (wire or v["FirstPayLen"] or maximum)
            or payload and not (0 < v["FirstPayLen"] <= maximum <= wire <= maximum*payload)
            or wire < payload or maximum > 65535):
        return False
    if (app != d["lwBytes"] or bool(calls) != bool(app) or calls > app or app > wire
            or not calls and v["FirstRecvLen"]
            or calls and not 0 < v["FirstRecvLen"] <= app
            or v["PeerClose"] < d["lwClosed"] or v["Lost"] > d["lwErrors"]):
        return False
    if not accept and (v["PostTarget"] or v["PostElse"] or calls or v["PeerClose"] or v["Lost"]):
        return False
    # All new timestamps are relative to the first pump, including valid 0 ms.
    for flag, key in ((payload, "FirstPayMs"), (target, "LastTargetMs"), (other, "LastOtherMs"),
                      (calls, "FirstRecvMs"), (calls, "LastRecvMs"), (accept, "AcceptMs"),
                      (v["StateChanges"], "LastStateMs")):
        if v[key] > d["lwMs"] or (not flag and v[key]):
            return False
    if (payload and v["FirstPayMs"] > v["LastTargetMs"]
            or accept and v["AcceptMs"] + pump != d["lwTAcceptedMs"]
            or calls and (v["FirstRecvMs"] + pump != d["lwTDataMs"]
                          or v["FirstRecvMs"] > v["LastRecvMs"]
                          or v["FirstRecvMs"] < max(v["AcceptMs"], v["FirstPayMs"]))):
        return False
    return (v["StateMask"] <= 0x7ff and not v["LastStateMask"] & ~v["StateMask"]
            and bool(v["PeakActive"]) == bool(v["StateMask"]) == bool(v["StateChanges"])
            and v["LastStateMask"].bit_count() <= v["PeakActive"]
            and (not accept or bool(v["StateMask"] & (1 << 4))))
