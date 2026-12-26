"""Validate one BT report. This test does not connect to a phone."""
from pathlib import Path
import argparse

def assess(text):
    lines=text.lstrip("\ufeff").strip().splitlines()
    if not lines or lines[0]!="CEProbe 4.3 / offline BearSSL TLS 1.2":
        return "WRONG_VERSION"
    schema=("phase providerErr clientErr serverErr cleanup","tls12 c2s s2c closed",
            "wireC wireS turns","helloMs dataMs elapsedMs")
    if len(lines)!=6 or lines[-1]!="[END]":
        return "INCOMPLETE"
    d={}
    for row,keys in zip(lines[1:-1],schema):
        if len(row.split())!=len(keys.split()): return "INCOMPLETE"
        for item,key in zip(row.split(),keys.split()):
            k,_,v=item.partition("=")
            if k!=key or not v.isascii() or not v.isdecimal() or len(v)>10 or int(v)>0xffffffff:
                return "INCOMPLETE"
            d[k]=int(v)
    if d["cleanup"]: return "CLEANUP"
    p=d["phase"]
    if not 1<=p<=7 or (d["tls12"],d["c2s"],d["s2c"],d["closed"])!=(
          int(p>=4),914 if p>=5 else 0,4092 if p>=6 else 0,int(p==7)):
        return "INCONSISTENT"
    if p<7:
        return ("","RANDOM","SETUP","HANDSHAKE","C2S","S2C","SHUTDOWN")[p]
    if (d["providerErr"] or d["clientErr"] or d["serverErr"] or not 1<=d["turns"]<=512 or
        d["wireC"]<=918 or d["wireS"]<=4096 or d["wireC"]+d["wireS"]>1024*d["turns"] or
        d["helloMs"]+d["dataMs"]>d["elapsedMs"]):
        return "INCONSISTENT"
    return "LOCAL_TLS12_ONLY"

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report",type=Path)
    data=cli.parse_args().report.read_bytes()
    print(assess(data.decode("utf-16" if data.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")))
