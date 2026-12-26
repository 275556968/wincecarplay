"""Read one CEProbe 3.9, 4.0 or 4.4 report offline. Never initiate a connection or merge runs."""
import argparse
from codecs import BOM_UTF16_LE, BOM_UTF16_BE
from pathlib import Path


def assess(text):
    lines = text.lstrip("\ufeff").strip().splitlines()
    if not lines or not lines[0].startswith(("CEProbe 3.9 / ","CEProbe 4.0 / ","CEProbe 4.4 / ")):
        return "WRONG_VERSION"
    if lines[-1] != "[END]" or sum(s.startswith("CEProbe ") for s in lines) != 1:
        return "INCOMPLETE"

    def row(key):
        found = [s for s in lines if s.startswith(key+" " if "=" in key else key+"=")]
        if len(found) != 1:
            return {}
        pairs = [v.split("=",1) for v in found[0].split() if "=" in v]
        return dict(pairs) if len(pairs)==len(dict(pairs)) else {}

    def matches(key, **expected):
        data = row(key)
        return all(data.get(k)==str(v) for k,v in expected.items())

    if not matches("RuleAbsent", RuleAbsent=1, cleanupCode=0) or not matches("dllRemoved", dllRemoved=1):
        return "CLEANUP"
    if row("scan").get("ioCleanup","0")!="0" or row("nextCallback").get("nextCleanup","0")!="0":
        return "CLEANUP"
    if not matches("Finish", Finish="secondCallback", armed=1):
        return "NO_SECOND_CALLBACK"
    if not matches("nextCallback", nextCleanup=0) or not matches("scan", ioCleanup=0):
        return "CLEANUP"
    for iface in ("rxIF=3", "rxIF=5"):
        data=row(iface)
        if not data:
            return "INCOMPLETE"
        if data.get("opened")=="1" and not matches(iface,restore=1,after=0):
            return "CLEANUP"
    if not matches("stopSource",stopSource="none",firstStop=0,secondStop=0):
        return "STOPPED"
    # Never promote activity on the other function, a 1.8 QueryType, or a
    # successful 2.9 version exchange into proof for this attachment.
    checks = [
        ("CONFIG", "nextCallback", dict(nextCallback=1,nextStatus=1,nextActive=5,nextScan=1)),
        ("NCM", "rxIF=3", dict(before=0,active=1,opened=1)),
        ("MUX", "muxResult", dict(muxResult=1,muxStage=5,major=2,minor=0,tx=20,rx=20)),
        ("LINK", "linkResult", dict(linkResult=1,stage=5,io=0,flags=18)),
        ("QUERY", "queryResult", dict(queryResult=1,stage=4,io=0,closed=1)),
    ]
    for stage,key,expected in checks:
        if not matches(key,**expected):
            return stage
    if lines[0].startswith("CEProbe 4.0 / "):
        key = row("keyFormat")
        if key.get("keyFormat") not in ("1","2") or key.get("keyBits") not in ("1024","2048","3072","4096"):
            return "KEY_FORMAT"
        return "PUBLIC_FORMAT_ONLY"
    if lines[0].startswith("CEProbe 4.4 / "):
        if not matches("replies",replies=2,segments=4):
            return "FLOW"
        for value in (row("replies").get("firstBody",""), row("queryResult").get("body","")):
            if not value.isascii() or not value.isdecimal() or len(value)>4 or not 1<=int(value)<=1020:
                return "FLOW"
        return "TWO_QUERIES_ONLY"
    return "LOCKDOWN_ONLY"


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report",type=Path)
    raw=cli.parse_args().report.read_bytes()
    report=raw.decode("utf-16" if raw.startswith((BOM_UTF16_LE,BOM_UTF16_BE)) else "utf-8-sig")
    print(assess(report))
