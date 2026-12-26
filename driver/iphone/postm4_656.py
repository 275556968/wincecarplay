"""Post-M4 exact delivery, CSeq/protocol/timeline, and /auth-setup evidence for CEProbe 6.56 SD."""
PREFIX = "lwN656"
ROWS = (
    tuple(PREFIX + k for k in (
        "M1Cseq", "M3Cseq", "M5Cseq", "PvM1Cseq", "PvM3Cseq",
        "PvM3Proto", "PvM3BodyLen", "PvM4RespLen",
        "M3Ms", "M5Ms", "PvM1Ms", "PvM3Ms",
    )),
    tuple(PREFIX + k for k in (
        "RespCalls", "RespWriteOk", "RespWriteErr", "RespOutErr",
        "PvM4WriteOk", "PvM4OutOk", "PvM4SeqEnd", "PvM4Acked",
        "PvM4AckMs", "TcpUnacked", "TcpRcvWnd", "AuthSetupSeen",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

PROTO_NAMES = {0: "NONE", 1: "RTSP/1.0", 2: "HTTP/1.1", 3: "OTHER"}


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
    if d["lwN656RespWriteOk"] > d["lwN656RespCalls"]:
        return False
    if d["lwN656PvM4OutOk"] and not d["lwN656PvM4WriteOk"]:
        return False
    if d["lwN656PvM4Acked"] and not d["lwN656PvM4SeqEnd"]:
        return False
    if d["lwN656PvM4RespLen"] and not d["lwN655PvM4Sent"]:
        return False
    if d["lwN656AuthSetupSeen"] > d["lwN655EncReqCount"]:
        return False
    return True


def details(report):
    d = {k: int(n) for k, n in (s.split("=", 1) for s in report.split()
         if s.startswith(PREFIX) and "=" in s) if k in FIELDS}
    if len(d) != len(FIELDS):
        return "postm4_656=INCOMPLETE"
    proto = PROTO_NAMES.get(d["lwN656PvM3Proto"], str(d["lwN656PvM3Proto"]))
    return (
        f"cseq=M1:{d['lwN656M1Cseq']},M3:{d['lwN656M3Cseq']},M5:{d['lwN656M5Cseq']},"
        f"PvM1:{d['lwN656PvM1Cseq']},PvM3:{d['lwN656PvM3Cseq']}({proto},{d['lwN656PvM3BodyLen']}B) "
        f"timeline=M3:{d['lwN656M3Ms']}ms,M5:{d['lwN656M5Ms']}ms,PvM1:{d['lwN656PvM1Ms']}ms,PvM3:{d['lwN656PvM3Ms']}ms\n"
        f"m4Delivery=respLen:{d['lwN656PvM4RespLen']}B writeOk:{d['lwN656PvM4WriteOk']} outOk:{d['lwN656PvM4OutOk']} "
        f"seqEnd:{d['lwN656PvM4SeqEnd']} acked:{d['lwN656PvM4Acked']}({d['lwN656PvM4AckMs']}ms) "
        f"allResp={d['lwN656RespWriteOk']}/{d['lwN656RespCalls']}(wErr={d['lwN656RespWriteErr']},oErr={d['lwN656RespOutErr']}) "
        f"unacked={d['lwN656TcpUnacked']} rcvWnd={d['lwN656TcpRcvWnd']} authSetup={d['lwN656AuthSetupSeen']}"
    )
