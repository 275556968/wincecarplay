"""Validate one CEProbe 4.5 CT report. Never initiates a connection or writes files."""
import argparse
from pathlib import Path


def assess(text):
    lines = text.lstrip("\ufeff").strip().splitlines()
    if not lines or lines[0] != "CEProbe 4.5 / offline RSA-2048 keygen and X.509 cert self-test":
        return "WRONG_VERSION"
    schema = (
        "phase providerErr c32Err clientErr serverErr cleanup",
        "rootBits hostBits devBits rootDer hostDer devDer",
        "c32Parsed tls12 c2s s2c closed",
        "rootMs hostMs certMs tlsMs elapsedMs",
    )
    if len(lines) != 6 or lines[-1] != "[END]":
        return "INCOMPLETE"
    d = {}
    for row, keys in zip(lines[1:-1], schema):
        if len(row.split()) != len(keys.split()):
            return "INCOMPLETE"
        for item, key in zip(row.split(), keys.split()):
            k, _, v = item.partition("=")
            if k != key or not v.isascii() or not v.isdecimal() or len(v) > 10 or int(v) > 0xFFFFFFFF:
                return "INCOMPLETE"
            d[k] = int(v)
    if d["cleanup"]:
        return "CLEANUP"
    p = d["phase"]
    if not 1 <= p <= 7:
        return "INCONSISTENT"
    if (d["c2s"], d["s2c"], d["closed"]) != (914 if p == 7 else 0, 4092 if p == 7 else 0, int(p == 7)):
        return "INCONSISTENT"
    if d["rootMs"] + d["hostMs"] + d["certMs"] + d["tlsMs"] > d["elapsedMs"]:
        return "INCONSISTENT"
    if p < 7:
        return ("", "RANDOM", "ROOT_KEY", "HOST_KEY", "CERTS", "CRYPT32", "TLS_VERIFY")[p]
    if (
        d["providerErr"]
        or d["c32Err"]
        or d["clientErr"]
        or d["serverErr"]
        or (d["rootBits"], d["hostBits"], d["devBits"]) != (2048, 2048, 2048)
        or not all(500 <= d[k] <= 1280 for k in ("rootDer", "hostDer", "devDer"))
        or (d["c32Parsed"], d["tls12"]) != (3, 1)
    ):
        return "INCONSISTENT"
    return "LOCAL_CERT45_ONLY"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path)
    data = cli.parse_args().report.read_bytes()
    print(assess(data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")))
