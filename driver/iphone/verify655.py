"""Pair-Verify and HAP encrypted control channel evidence for CEProbe 6.55 SD."""
PREFIX = "lwN655"
ROWS = (
    tuple(PREFIX + k for k in (
        "PvM1Seen", "PvM2Sent", "PvM2Ms", "PvM3Seen", "PvM3DecOk",
        "PvM3HasSig", "PvM4Sent", "PvStageMs", "PvLastErr", "HapActive",
    )),
    tuple(PREFIX + k for k in (
        "HapDecFrames", "HapDecBytes", "HapDecErr", "HapEncFrames", "HapEncBytes",
        "EncReqCount", "EncFirstMethod", "EncFirstPath", "EncFirstLen", "EncFirstMs",
        "EncSecondMethod", "EncSecondPath",
    )),
    tuple(PREFIX + k for k in (
        "EncInfoSent", "EncRespCount", "EncRespBytes", "EncLastMethod",
        "EncLastPath", "EncLastMs",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

METHOD_NAMES = {
    0: "NONE", 1: "GET", 2: "POST", 3: "SETUP", 4: "RECORD",
    5: "SET_PARAMETER", 6: "GET_PARAMETER", 7: "FLUSH", 8: "TEARDOWN",
    9: "OTHER",
}
PATH_NAMES = {
    0: "NONE", 1: "/info", 2: "/command", 3: "/feedback",
    4: "/pair-verify", 5: "/pair-setup", 6: "rtsp://", 7: "OTHER",
    8: "/auth-setup",
}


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
    if d["lwN655PvM2Sent"] > d["lwN655PvM1Seen"]:
        return False
    if d["lwN655PvM3DecOk"] > d["lwN655PvM3Seen"]:
        return False
    if d["lwN655PvM4Sent"] > d["lwN655PvM3DecOk"]:
        return False
    if d["lwN655HapActive"] and not d["lwN655PvM4Sent"]:
        return False
    if d["lwN655EncInfoSent"] > d["lwN655EncRespCount"]:
        return False
    if d["lwN655EncReqCount"] and not d["lwN655HapDecFrames"]:
        return False
    if d["lwN655EncRespCount"] and not d["lwN655HapEncFrames"]:
        return False
    return True


def details(report):
    d = {k: int(n) for k, n in (s.split("=", 1) for s in report.split()
         if s.startswith(PREFIX) and "=" in s) if k in FIELDS}
    if len(d) != len(FIELDS):
        return "verify655=INCOMPLETE"
    m1 = METHOD_NAMES.get(d["lwN655EncFirstMethod"], str(d["lwN655EncFirstMethod"]))
    p1 = PATH_NAMES.get(d["lwN655EncFirstPath"], str(d["lwN655EncFirstPath"]))
    m2 = METHOD_NAMES.get(d["lwN655EncSecondMethod"], str(d["lwN655EncSecondMethod"]))
    p2 = PATH_NAMES.get(d["lwN655EncSecondPath"], str(d["lwN655EncSecondPath"]))
    ml = METHOD_NAMES.get(d["lwN655EncLastMethod"], str(d["lwN655EncLastMethod"]))
    pl = PATH_NAMES.get(d["lwN655EncLastPath"], str(d["lwN655EncLastPath"]))
    return (
        f"pairVerify=M1:{d['lwN655PvM1Seen']} M2:{d['lwN655PvM2Sent']}({d['lwN655PvM2Ms']}ms) "
        f"M3:{d['lwN655PvM3Seen']}/dec:{d['lwN655PvM3DecOk']}/sig:{d['lwN655PvM3HasSig']} "
        f"M4:{d['lwN655PvM4Sent']}({d['lwN655PvStageMs']}ms) err={d['lwN655PvLastErr']} "
        f"hapActive={d['lwN655HapActive']}\n"
        f"hapChannel=dec:{d['lwN655HapDecFrames']}f/{d['lwN655HapDecBytes']}B(err={d['lwN655HapDecErr']}) "
        f"enc:{d['lwN655HapEncFrames']}f/{d['lwN655HapEncBytes']}B "
        f"reqs={d['lwN655EncReqCount']} first={m1}:{p1}({d['lwN655EncFirstLen']}B,{d['lwN655EncFirstMs']}ms) "
        f"second={m2}:{p2} last={ml}:{pl}({d['lwN655EncLastMs']}ms) "
        f"infoSent={d['lwN655EncInfoSent']} resp={d['lwN655EncRespCount']}/{d['lwN655EncRespBytes']}B"
    )
