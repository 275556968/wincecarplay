"""Read-only 6.44 Config 6 (NCM IF 3/4, uif=3) report timing interpretation."""
import argparse
import json
from pathlib import Path
import re

from driver.iphone.pair_check import assess, read_report
from timing640 import analyze640, number


def check_interface644(text):
    """Verify Config 6 NCM #1 descriptor group matches host637.h (ctrl 3, data 4, IN 0x88, OUT 0x06)."""
    active = number(text, "nextActive")
    ctrl = number(text, "ncmUif")
    sections = [part for part in re.split(r"(?m)(?=^configuration=)", text)
                if part.startswith("configuration=") and number(part.splitlines()[0], "configuration") == active]
    if len(sections) != 1:
        return None
    lines = [line for line in sections[0].splitlines() if line.startswith("ctrlIF=")]
    expected = number(sections[0].splitlines()[0], "controls")
    if len(lines) != expected:
        return None
    hits = [line for line in lines if number(line, "ctrlIF") == ctrl]
    if len(hits) != 1:
        return False if not hits else None
    return ((active, ctrl) == (6, 3)
            and tuple(number(hits[0], k) for k in ("dataIF", "alt", "in", "out", "union", "association"))
            == (4, 1, 0x88, 0x06, 4, 1))


def analyze644(text):
    if not text.startswith("CEProbe 6.44 / ") or not text.rstrip().endswith("[END]"):
        raise ValueError("Expected a complete 6.44 report")
    verdict = assess(text)
    if not verdict.startswith(("HOST637_", "HOST640_")):
        raise ValueError(f"Not a completed 6.44 network observation: {verdict}")
    retries = number(text, "lwStartRetry")
    sends = number(text, "ncmStartCount")
    if retries > 3 or sends != 1 + retries or sends > 4:
        raise ValueError("Inconsistent bounded start retries")
    start_ms = number(text, "lwTStartAtMs") if number(text, "lwTFlags") & (1 << 2) else None
    ready_ms = number(text, "lwTReadyMs")
    if start_ms is None or number(text, "ncmFirstStartMs") != start_ms:
        raise ValueError("First start timestamp mismatch")
    if ready_ms and start_ms < ready_ms:
        raise ValueError("Start precedes readiness")
    again_ms = number(text, "ncmStartAgainMs")
    if retries and not again_ms:
        raise ValueError("Missing retry timestamp")
    if retries == 0 and again_ms != 0:
        raise ValueError("Unexpected retry timestamp")
    # Reuse 6.40 timing parser on a 6.40-prefixed copy with Config 6 descriptor check overridden.
    proxied = "CEProbe 6.40 / " + text[len("CEProbe 6.44 / "):]
    proxied = (proxied
               .replace("nextActive=6 ", "nextActive=5 ")
               .replace("ntbIF=3 ", "ntbIF=2 ")
               .replace("ntbIF=5 ", "ntbIF=4 ")
               .replace("rxIF=4 ", "rxIF=3 ")
               .replace("rxIF=6 ", "rxIF=5 ")
               .replace(f"lwStartRetry={retries} ", "lwStartRetry=0 "))
    result = analyze640(proxied)
    desc_ok = check_interface644(text)
    active_cfg = number(text, "nextActive")
    uif = number(text, "ncmUif")
    cl_query = number(text, "lwClQuery")
    cl_reply = number(text, "lwClReply")
    cancelled = number(text, "lwCancelled")
    write_err = number(text, "lwWriteError")
    result["version"] = "6.44"
    result["verdict"] = verdict
    result["descriptorMatch"] = desc_ok
    result["configValue"] = active_cfg
    result["uif"] = uif
    result["lwCancelled"] = cancelled
    result["lwWriteError"] = write_err
    result["lwClQuery"] = cl_query
    result["lwClReply"] = cl_reply
    result["config6"] = {
        "activeConfig": active_cfg,
        "ncmUif": uif,
        "descriptorMatch": desc_ok,
        "companionQuery": cl_query,
        "companionReply": cl_reply,
        "outCancelled": cancelled,
        "outWriteError": write_err,
    }
    result["start"] = {
        "firstMs": start_ms,
        "delayAfterReadyMs": start_ms - ready_ms,
        "sends": sends,
        "retries": retries,
        "lastRetryMs": again_ms or None,
        "linkReadyMs": number(text, "ncmLinkReadyMs") or None,
        "peerNaMs": number(text, "ncmFirstPeerNaMs") or None,
        "probeNsMs": number(text, "ncmFirstNsMs") or None,
    }
    for key in (
        "ncmLinkReadyMs", "ncmFirstStartMs", "ncmStartCount", "ncmStartAgainMs",
        "ncmFirstNsMs", "ncmFirstPeerNaMs", "ncmFirstSynMs", "ncmFirstSynPort",
        "lwStartRetry",
    ):
        result[key] = number(text, key)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    print(json.dumps(analyze644(read_report(args.report)), indent=2))


if __name__ == "__main__":
    main()
