"""Check one CEProbe 4.1 CRnn report. No device or certificate-store access."""
from pathlib import Path
import argparse


def assess(text):
    lines = text.lstrip("\ufeff").strip().splitlines()
    if not lines or lines[0] != "CEProbe 4.1 / offline crypto self-test":
        return "WRONG_VERSION"
    if len(lines) != 9 or lines[-1] != "[END]":
        return "INCOMPLETE"
    schema = [
        "contextApi randomApi hashApi rsaApi",
        "provider open openErr random randomErr sha256 hashErr rsaValid rsaReject rsaErr",
        "provider open openErr random randomErr sha256 hashErr rsaValid rsaReject rsaErr",
        "dpapi protect changed unprotect match dpErr",
        "crypt32 certApi parsed certErr",
        "secur32 loadErr table direct packageApi package status",
        "cleanup elapsedMs checksPass",
    ]
    rows = []
    for line, cols in zip(lines[1:-1], schema):
        fields = line.split()
        if len(fields) != len(cols.split()):
            return "INCOMPLETE"
        row = {}
        for item, key in zip(fields, cols.split()):
            name, _, val = item.partition("=")
            if name != key or not val.isascii() or not val.isdecimal() or len(val)>10 or int(val)>0xffffffff:
                return "INCOMPLETE"
            if not key.endswith("Err") and key not in ("status","cleanup","elapsedMs","provider") and val not in ("0","1"):
                return "INCOMPLETE"
            row[key] = int(val)
        rows.append(row)
    api, aes, full, dpapi, cert, sspi, result = rows
    if result["cleanup"]:
        return "CLEANUP"
    if (aes["provider"], full["provider"]) != (24, 1):
        return "INCOMPLETE"
    # Require all algorithms on the same provider, never merge two partial results.
    capable = all(api.values()) and any(
        all(row[k] for k in ("open","random","sha256","rsaValid","rsaReject"))
        and not any(v for k,v in row.items() if k.endswith("Err"))
        for row in (aes,full))
    storage = all(dpapi[k] for k in ("dpapi","protect","changed","unprotect","match")) and not dpapi["dpErr"]
    parsed = cert["crypt32"] and cert["certApi"] and cert["parsed"] and not cert["certErr"]
    package = sspi["secur32"] and sspi["packageApi"] and sspi["package"] and not sspi["status"] and not sspi["loadErr"]
    gaps = [name for name,ok in [("PROVIDER",capable),("DPAPI",storage),("CERT",parsed),("PACKAGE",package)] if not ok]
    if result["checksPass"] != int(not gaps):
        return "INCONSISTENT"
    return "PARTIAL " + " ".join(gaps) if gaps else "LOCAL_CHECKS_ONLY"


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    data=parser.parse_args().report.read_bytes()
    print(assess(data.decode("utf-16" if data.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")))
