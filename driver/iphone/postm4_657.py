"""Live TCP window/unacked, M6 wire ACK, NDP NS breakdown, and non-sensitive RTSP header metadata for CEProbe 6.57 SD."""
PREFIX = "lwN657"
ROWS = (
    tuple(PREFIX + k for k in (
        "M6SeqEnd", "M6Acked", "M6AckMs",
        "LiveWndM4", "LiveWndAck", "LiveWndStop", "LiveUnackStop",
        "NsForUs", "NsDad", "NsOther", "NaQueued", "PostM4Rx",
    )),
    tuple(PREFIX + k for k in (
        "M1Ct", "M1Hkp", "M1HdrCnt", "M1HdrMask",
        "PvM1Ct", "PvM1Hkp", "PvM1HdrMask",
        "PvM3Ct", "PvM3Hkp", "PvM3HdrCnt", "PvM3HdrMask", "M6RespLen",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

CT_NAMES = {0: "NONE", 1: "octet-stream", 2: "bplist", 3: "other"}


def collect(lines, row):
    data = {}
    for keys in ROWS:
        group = row(keys[0])
        if group.keys() != set(keys):
            return None
        source = next(s for s in lines if s.startswith(keys[0] + "="))
        if len(source.split()) != len(keys):
            return None
        data.update(group)
    return data


def consistent(d):
    if d["lwN657M6Acked"] and not d["lwN657M6SeqEnd"]:
        return False
    if d["lwN657M6RespLen"] and not d["lwN649M6Sent"]:
        return False
    if d["lwN657NsForUs"] + d["lwN657NsDad"] + d["lwN657NsOther"] > d["lwFrNS"]:
        return False
    return True


def details(report):
    d = {k: int(n) for k, n in (s.split("=", 1) for s in report.split()
         if s.startswith(PREFIX) and "=" in s) if k in FIELDS}
    if len(d) != len(FIELDS):
        return "postm4_657=INCOMPLETE"
    m1ct = CT_NAMES.get(d["lwN657M1Ct"], str(d["lwN657M1Ct"]))
    p1ct = CT_NAMES.get(d["lwN657PvM1Ct"], str(d["lwN657PvM1Ct"]))
    p3ct = CT_NAMES.get(d["lwN657PvM3Ct"], str(d["lwN657PvM3Ct"]))
    return (
        f"m6Live=resp:{d['lwN657M6RespLen']}B seqEnd:{d['lwN657M6SeqEnd']} "
        f"acked:{d['lwN657M6Acked']}({d['lwN657M6AckMs']}ms) "
        f"liveWnd=m4:{d['lwN657LiveWndM4']},ack:{d['lwN657LiveWndAck']},stop:{d['lwN657LiveWndStop']} "
        f"unackStop:{d['lwN657LiveUnackStop']} postM4Rx:{d['lwN657PostM4Rx']} "
        f"ndp=forUs:{d['lwN657NsForUs']},dad:{d['lwN657NsDad']},other:{d['lwN657NsOther']},naQ:{d['lwN657NaQueued']}\n"
        f"rtspHdr=M1({m1ct},hkp={d['lwN657M1Hkp']},cnt={d['lwN657M1HdrCnt']},mask=0x{d['lwN657M1HdrMask']:x}) "
        f"PvM1({p1ct},hkp={d['lwN657PvM1Hkp']},mask=0x{d['lwN657PvM1HdrMask']:x}) "
        f"PvM3({p3ct},hkp={d['lwN657PvM3Hkp']},cnt={d['lwN657PvM3HdrCnt']},mask=0x{d['lwN657PvM3HdrMask']:x})"
    )
