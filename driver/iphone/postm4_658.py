"""60s interactive window, POST /auth-setup responder, post-M4 raw/plain probe, and extended non-sensitive RTSP header names for CEProbe 6.58 SD."""
PREFIX = "lwN658"
ROWS = (
    tuple(PREFIX + k for k in (
        "M1Proto", "PvM1Proto", "M1HdrMask2", "PvM1HdrMask2", "PvM3HdrMask2",
        "M1UnkHdrs", "AuthSetupMode", "AuthSetupResp", "PostM4First2",
        "PostM4Plain", "PostM4BytesRaw", "WindowMs",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

PROTO_NAMES = {0: "NONE", 1: "RTSP/1.0", 2: "HTTP/1.1", 3: "other"}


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
    if d["lwN658AuthSetupResp"] > d["lwN656AuthSetupSeen"]:
        return False
    if d["lwN658PostM4Plain"] and not d["lwN658PostM4BytesRaw"]:
        return False
    if d["lwN658PostM4First2"] and not d["lwN658PostM4BytesRaw"]:
        return False
    return True


def details(report):
    d = {k: int(n) for k, n in (s.split("=", 1) for s in report.split()
         if s.startswith(PREFIX) and "=" in s) if k in FIELDS}
    if len(d) != len(FIELDS):
        return "postm4_658=INCOMPLETE"
    m1p = PROTO_NAMES.get(d["lwN658M1Proto"], str(d["lwN658M1Proto"]))
    p1p = PROTO_NAMES.get(d["lwN658PvM1Proto"], str(d["lwN658PvM1Proto"]))
    return (
        f"hdr2=M1({m1p},m2=0x{d['lwN658M1HdrMask2']:x},unk={d['lwN658M1UnkHdrs']}) "
        f"PvM1({p1p},m2=0x{d['lwN658PvM1HdrMask2']:x}) "
        f"PvM3(m2=0x{d['lwN658PvM3HdrMask2']:x}) "
        f"auth658=mode:{d['lwN658AuthSetupMode']},resp:{d['lwN658AuthSetupResp']} "
        f"postM4Raw=bytes:{d['lwN658PostM4BytesRaw']},first2:0x{d['lwN658PostM4First2']:04x},plain:{d['lwN658PostM4Plain']} "
        f"win={d['lwN658WindowMs']}ms"
    )
