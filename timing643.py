"""Read-only 6.43 timing, long NDP and RouteGuidance-identification run interpretation."""
import argparse
import json
from pathlib import Path

from driver.iphone.pair_check import assess, read_report
from timing640 import (
    T640_EVENT_NAMES, T640_FIELDS, T640_NEIGHBOR_STATES,
    check_interface, number,
)

EXTRA_FIELDS = (
    "ncmLinkReadyMs", "ncmFirstStartMs", "ncmStartCount", "ncmStartAgainMs",
    "ncmFirstNsMs", "ncmFirstPeerNaMs",
)


def _events(d):
    flags = d["lwTFlags"]
    fields = (
        "lwTBootMs", "lwTReadyMs", "lwTStartAtMs", "lwTStartDoneMs",
        "lwTPumpMs", "lwTInMs", "lwTRxMs", "lwTOutFullMs", "lwTNsMs",
        "lwTFrNsMs", "lwTNaSeenMs", "lwTNaMatchMs", "lwTSynMs", "lwTSaMs",
        "lwTAcceptedMs", "lwTDataMs", "lwTClosedMs", "lwTPreFirstMs",
        "lwTPreIdMs",
    )
    return {name: (d[field] if flags & (1 << bit) else None)
            for bit, (name, field) in enumerate(zip(T640_EVENT_NAMES, fields))}


def analyze643(text):
    if not text.startswith("CEProbe 6.43 / ") or not text.rstrip().endswith("[END]"):
        raise ValueError("Expected a complete 6.43 report")
    verdict = assess(text)
    if not verdict.startswith(("HOST637_", "HOST640_")):
        raise ValueError("Not a completed 6.41 network observation")
    d = {k: number(text, k) for k in tuple(T640_FIELDS) + EXTRA_FIELDS}
    if d["lwTFlags"] > 0x7ffff or d["lwTReady"] > 15:
        raise ValueError("Invalid 6.43 event mask")
    if d["lwTPoll"] != d["lwTPollMsg"] + d["lwTPollTimeout"] + d["lwTPollError"]:
        raise ValueError("Invalid post-start control totals")
    if d["lwTPollStored"] != min(d["lwTPollMsg"], 4):
        raise ValueError("Invalid stored control count")
    if d["lwTPollMore"] != d["lwTPollMsg"] - d["lwTPollStored"]:
        raise ValueError("Invalid omitted control count")
    retries = number(text, "lwStartRetry")
    if retries > 3 or d["ncmStartCount"] != 1 + retries:
        raise ValueError("Inconsistent bounded start retries")
    if d["ncmStartCount"] > 4:
        raise ValueError("Start send count exceeds four")
    events = _events(d)
    start_ms = d["lwTStartAtMs"] if d["lwTFlags"] & (1 << 2) else None
    if start_ms is None or d["ncmFirstStartMs"] != start_ms:
        raise ValueError("First start timestamp mismatch")
    if d["lwTReadyMs"] and start_ms < d["lwTReadyMs"]:
        raise ValueError("Start precedes readiness")
    pre_peer = bool(d["lwTRxMs"] and start_ms > d["lwTRxMs"])
    if pre_peer and start_ms - d["lwTRxMs"] < 490:
        raise ValueError("Pre-start peer grace is shorter than expected")
    if retries and not d["ncmStartAgainMs"]:
        raise ValueError("Missing retry timestamp")
    if retries == 0 and d["ncmStartAgainMs"] != 0:
        raise ValueError("Unexpected retry timestamp")
    control = [{"ms": d[f"lwTCtl{i}Ms"], "kind": d[f"lwTCtl{i}Kind"],
                "length": d[f"lwTCtl{i}Len"]} for i in range(d["lwTPollStored"])]
    pre = []
    lines = text.splitlines()
    for i in range(number(text, "postSeqCount")):
        prefix = f"postMsg{i} kind="
        matches = [line for line in lines if line.startswith(prefix)]
        if len(matches) != 1 or " len=" not in matches[0]:
            raise ValueError(f"Missing pre-start message {i}")
        kind, length = matches[0][len(prefix):].split(" len=", 1)
        pre.append({"ms": d[f"lwTPre{i}Ms"], "kind": int(kind), "length": int(length)})
    result = {k: number(text, k) for k in (
        "startMs", "postMs", "lwMs", "lwRxBlocks", "lwSubmitted", "lwFull",
        "lwNaMatch", "lwFragHead", "lwNonFirst", "lwSyn7000", "lwSaFull",
        "lwAccepted", "lwBytes", "lwStartRetry",
    )}
    result.update(
        version="6.43", verdict=verdict, sd=text.splitlines()[0].endswith(" / SD"),
        descriptorMatch=check_interface(text), origin="post60_entry",
        eventFlags=d["lwTFlags"], eventsMs=events,
        readyMask=d["lwTReady"],
        ready={"address": bool(d["lwTReady"] & 1), "port": bool(d["lwTReady"] & 2),
               "interface": bool(d["lwTReady"] & 4), "listener": bool(d["lwTReady"] & 8)},
        start={"firstMs": start_ms, "delayAfterReadyMs": start_ms - d["lwTReadyMs"],
               "prePeerGraceMs": start_ms - d["lwTRxMs"] if pre_peer else None,
               "peerSeenBeforeStart": pre_peer, "sends": d["ncmStartCount"],
               "retries": retries, "lastRetryMs": d["ncmStartAgainMs"] or None,
               "lastRetryAfterPeerNa": bool(start_ms and d["ncmStartAgainMs"] and d["ncmFirstPeerNaMs"]
                   and d["ncmFirstPeerNaMs"] > start_ms
                   and d["ncmStartAgainMs"] > d["ncmFirstPeerNaMs"]),
               "linkReadyMs": d["ncmLinkReadyMs"] or None,
               "peerNaMs": d["ncmFirstPeerNaMs"] or None,
               "probeNsMs": d["ncmFirstNsMs"] or None},
        preStartMessages=pre,
        afterStartControl={"poll": d["lwTPoll"], "messages": d["lwTPollMsg"],
            "timeouts": d["lwTPollTimeout"], "errors": d["lwTPollError"],
            "stored": d["lwTPollStored"], "omitted": d["lwTPollMore"], "first": control},
        pumpCalls=d["lwTPumpCalls"], inSubmits=d["lwTInSubmits"],
        maxPumpGapMs=d["lwTMaxGap"],
        neighbor={"state": T640_NEIGHBOR_STATES[d["lwTNDState"]]
            if d["lwTNDState"] < len(T640_NEIGHBOR_STATES) else "other",
            "seenStates": [T640_NEIGHBOR_STATES[i] for i in range(len(T640_NEIGHBOR_STATES))
                           if d["lwTNDSeen"] & (1 << i)],
            "changes": d["lwTNDChanges"], "queuedSamples": d["lwTNDQueued"]},
        incomingToUs={"any": d["lwTDstAny"], "tcp": d["lwTDstTCP"],
            "tcp7000": d["lwTDst7000"], "udp": d["lwTDstUDP"],
            "icmp6": d["lwTDstICMP6"]})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        rows = [analyze643(read_report(path)) for path in args.report]
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
