"""Classify a single TLnn report without recording or replaying any TLS token."""
import argparse
from pathlib import Path

BAD=0xffffffff
CONTINUE=0x90312
TRIAL="requested enabled acquire init bytes wire legacy versions suites ecdheRsaGcm suite13 ms"
FLAGS="secur32 api enabled ecdheRsaGcm suite13 modernOffer".split()


def row(line,columns):
    items=line.split()
    if len(items)!=len(columns.split()):
        return None
    out={}
    for item,field in zip(items,columns.split()):
        name,_,value=item.partition("=")
        if name!=field or not value.isascii() or not value.isdecimal() or len(value)>10 or int(value)>BAD:
            return None
        if name in FLAGS and value not in ("0","1"):
            return None
        out[name]=int(value)
    return out


def assess(text):
    lines=text.lstrip("\ufeff").strip().splitlines()
    if not lines or lines[0]!="CEProbe 4.2 / local TLS offer only":
        return "WRONG_VERSION"
    if len(lines)!=6 or lines[-1]!="[END]":
        return "INCOMPLETE"
    api,a,b,final=[row(line,cols) for line,cols in zip(lines[1:5],
        ("secur32 loadErr api",TRIAL,TRIAL,"cleanup modernOffer"))]
    if not all((api,a,b,final)):
        return "INCOMPLETE"
    if final["cleanup"]:
        return "CLEANUP"
    if api["api"] and (not api["secur32"] or api["loadErr"]):
        return "INCONSISTENT"
    modern=False
    for req,t in ((0,a),(2048,b)):
        if t["requested"]!=req or t["enabled"]!=api["api"]:
            return "INCONSISTENT"
        if not t["enabled"] and t["acquire"]!=BAD:
            return "INCONSISTENT"
        if t["acquire"] and (t["init"]!=BAD or t["bytes"]):
            return "INCONSISTENT"
        if not t["wire"]:
            if any(t[k] for k in ("legacy","versions","suites","ecdheRsaGcm","suite13")):
                return "INCONSISTENT"
            continue
        if t["acquire"] or t["init"]!=CONTINUE or not 768<=t["legacy"]<=771 or not t["suites"]:
            return "INCONSISTENT"
        if t["wire"]==2:
            if t["versions"] or t["ecdheRsaGcm"] or t["suite13"] or not 27+3*t["suites"]<=t["bytes"]<=32768:
                return "INCONSISTENT"
            continue
        if t["wire"]!=1 or not 48+2*t["suites"]<=t["bytes"]<=16389 or t["versions"]>15:
            return "INCONSISTENT"
        if t["versions"]&8 and t["legacy"]!=771:
            return "INCONSISTENT"
        offered=t["versions"] or (4 if t["legacy"]==771 else 0)
        modern|=bool(offered&4 or (offered&8 and t["suite13"]))
    if final["modernOffer"]!=int(modern):
        return "INCONSISTENT"
    if modern: return "MODERN_OFFER_ONLY"
    if not api["api"]: return "MISSING_API"
    if a["wire"] or b["wire"]: return "NO_MODERN_OFFER_SEEN"
    if a["init"]==CONTINUE or b["init"]==CONTINUE: return "UNRECOGNIZED"
    return "NO_TOKEN"


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    data=parser.parse_args().report.read_bytes()
    print(assess(data.decode("utf-16" if data.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")))
