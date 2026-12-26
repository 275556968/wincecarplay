"""Validate only CEProbe LAB summaries. A lab verdict never represents an iPhone."""
from pathlib import Path
import argparse
import re

HEADER = "CEProbe 5.9 LAB / synthetic offline self-test"
# Expected observations for the fixed, public verification fixture.
# result, cert bytes, test digest, test signature, simulated turns, observation
EXPECTED = (
    (1,323,32,64,2,1), (2,323,32,64,2,0), (4,323,32,64,2,0),
    (8,0,0,0,0,0), (5,322,0,0,0,0), (5,323,31,0,1,0),
    (9,323,32,0,1,0), (6,323,0,0,1,0), (7,323,0,0,1,0),
    (1,323,32,64,2,2), (1,323,32,64,2,0), (5,323,0,0,1,0),
    (5,323,32,63,1,0), (5,323,32,64,2,0),
)


def _numbers(line, keys):
    row = []
    parts = line.split(" ")
    if len(parts) != len(keys):
        raise ValueError
    for name, part in zip(keys, parts):
        key, _, val = part.partition("=")
        if key != name or not re.fullmatch(r"0|[1-9][0-9]{0,9}", val) or int(val) > 0xffffffff:
            raise ValueError
        row.append(int(val))
    return row


def assess(text):
    lines = text.removeprefix("\ufeff").splitlines()
    if not lines or lines[0] != HEADER:
        return "NOT_LAB59"
    if len(lines) != 5+len(EXPECTED) or lines[-1] != "[END]":
        return "LAB_INCOMPLETE"
    if lines[1] != "labOnly=1 phone=0 liveAuth=0 transport=0":
        return "LAB_INVALID"
    try:
        good, valid, invalid, crypto_ms = _numbers(
            lines[2], ("sampleOK","verifyOK","rejectBad","verifyMs"))
        # All sample timers start after verification, within the total timer.
        measured_ms = crypto_ms
        for i, expected in enumerate(EXPECTED, 1):
            n, result, cert, digest, sig, turns, io, err, elapsed, follow = _numbers(
                lines[i+2], ("case","authResult","cert","challenge","signature",
                             "turns","authIo","authErr","authMs","follow"))
            measured_ms += elapsed
            if n != i or (result,cert,digest,sig,turns,follow) != expected:
                return "LAB_INCONSISTENT"
            if io != int(result==6) or err != (result if result>=5 else 0):
                return "LAB_INCONSISTENT"
        cleanup, total, count, passed = _numbers(
            lines[-2], ("cleanup","elapsedMs","cases","checksPass"))
    except ValueError:
        return "LAB_INVALID"
    if cleanup:
        return "LAB_CLEANUP"
    if count != len(EXPECTED) or measured_ms > total or max(good, valid, invalid, passed)>1:
        return "LAB_INCONSISTENT"
    if not (good and valid and invalid and passed):
        return "LAB_FAILED"
    return "LAB_SELFTEST_ONLY"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path)
    data = cli.parse_args().report.read_bytes()
    result = assess(data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"))
    print(result)
    print("Offline test only. No real phone or accessory authentication verdict.")
    raise SystemExit(0 if result=="LAB_SELFTEST_ONLY" else 1)
