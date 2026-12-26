"""Read-only 6.39 evidence check and 6.40 timing interpretation."""
import argparse
import json
from pathlib import Path
import re

from driver.iphone.pair_check import assess, read_report


def number(text, key):
    values = re.findall(r"(?<!\S)" + re.escape(key) + r"=(\S+)", text)
    if len(values) != 1 or not re.fullmatch(r"[0-9]{1,10}", values[0]):
        raise ValueError(f"Missing, repeated or malformed {key}")
    value = int(values[0])
    if value > 0xffffffff:
        raise ValueError(f"Out-of-range {key}")
    return value


def check_interface(text):
    """Only use the selected configuration's descriptor group, not a later one."""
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
    # host637.h: cfg 5, control descriptor 4, data 5, IN 0x88 and OUT 0x06.
    return ((active, ctrl) == (5, 4)
            and tuple(number(hits[0], k) for k in ("dataIF", "alt", "in", "out", "union", "association"))
            == (5, 1, 0x88, 0x06, 5, 1))


T640_FIELDS = (
    "lwTFlags lwTReady lwTBootMs lwTReadyMs lwTStartAtMs lwTStartDoneMs lwTPumpMs lwTInMs "
    "lwTRxMs lwTOutFullMs lwTNsMs lwTFrNsMs lwTNaSeenMs lwTNaMatchMs lwTSynMs "
    "lwTSaMs lwTAcceptedMs lwTDataMs lwTClosedMs lwTPreFirstMs lwTPreIdMs lwTMaxGap "
    "lwTPumpCalls lwTInSubmits lwTPoll lwTPollMsg lwTPollTimeout lwTPollError "
    "lwTPollStored lwTPollMore "
    + " ".join(f"lwTPre{i}Ms" for i in range(16))
    + " " + " ".join(f"lwTCtl{i}{k}" for i in range(4) for k in ("Ms", "Kind", "Len"))
    + " lwTNDState lwTNDSeen lwTNDChanges lwTNDQueued lwTDstAny lwTDstTCP "
    "lwTDst7000 lwTDstUDP lwTDstICMP6"
).split()
T640_EVENT_NAMES = (
    "boot", "readyCheck", "startRequest", "startReturn", "firstPump", "firstReadSubmit",
    "firstIpv6", "firstOutComplete", "firstNsWritten", "firstPeerNs", "firstNaSeen",
    "firstNaTarget", "firstSyn7000", "firstSynAckWritten", "firstAccepted", "firstData",
    "firstClosed", "firstPostMessage", "identificationAccepted"
)
T640_NEIGHBOR_STATES = ("none", "incomplete", "reachable", "stale", "delay", "probe")


def analyze640(text):
    if not text.startswith("CEProbe 6.40 / ") or not text.rstrip().endswith("[END]"):
        raise ValueError("Expected a complete 6.40 report")
    verdict = assess(text)
    if not verdict.startswith(("HOST637_", "HOST640_")):
        raise ValueError("Not a completed 6.40 network observation")
    d = {k: number(text, k) for k in T640_FIELDS}
    if d["lwTFlags"] > 0x7ffff or d["lwTReady"] > 15:
        raise ValueError("Invalid 6.40 event mask")
    if d["lwTPoll"] != d["lwTPollMsg"] + d["lwTPollTimeout"] + d["lwTPollError"]:
        raise ValueError("Invalid post-start control totals")
    flags = d["lwTFlags"]
    events = {name: (d[field] if flags & (1 << bit) else None)
              for bit, (name, field) in enumerate(zip(T640_EVENT_NAMES, (
                  "lwTBootMs", "lwTReadyMs", "lwTStartAtMs", "lwTStartDoneMs",
                  "lwTPumpMs", "lwTInMs", "lwTRxMs", "lwTOutFullMs", "lwTNsMs",
                  "lwTFrNsMs", "lwTNaSeenMs", "lwTNaMatchMs", "lwTSynMs", "lwTSaMs",
                  "lwTAcceptedMs", "lwTDataMs", "lwTClosedMs", "lwTPreFirstMs",
                  "lwTPreIdMs")))}
    control = [{"ms": d[f"lwTCtl{i}Ms"], "kind": d[f"lwTCtl{i}Kind"],
                "length": d[f"lwTCtl{i}Len"]} for i in range(d["lwTPollStored"])]
    pre = []
    lines = text.splitlines()
    for i in range(number(text, "postSeqCount")):
        prefix = f"postMsg{i} kind="
        matches = [line for line in lines if line.startswith(prefix)]
        if len(matches) != 1 or f"len=" not in matches[0]:
            raise ValueError(f"Missing pre-start message {i}")
        kind, length = matches[0][len(prefix):].split(" len=", 1)
        pre.append({"ms": d[f"lwTPre{i}Ms"], "kind": int(kind), "length": int(length)})
    result = {k: number(text, k) for k in (
        "startMs", "postMs", "lwMs", "lwRxBlocks", "lwSubmitted", "lwFull",
        "lwNaMatch", "lwFragHead", "lwNonFirst", "lwSyn7000", "lwSaFull",
        "lwAccepted", "lwBytes"
    )}
    result.update(
        version="6.40", verdict=verdict, sd=text.splitlines()[0].endswith(" / SD"),
        descriptorMatch=check_interface(text), origin="post60_entry",
        eventFlags=d["lwTFlags"], eventsMs=events,
        readyMask=d["lwTReady"], ready={"address": bool(d["lwTReady"] & 1),
            "port": bool(d["lwTReady"] & 2), "interface": bool(d["lwTReady"] & 4),
            "listener": bool(d["lwTReady"] & 8)},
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


def analyze(text):
    if text.startswith("CEProbe 6.40 / "):
        return analyze640(text)
    if not text.startswith("CEProbe 6.39 / ") or not text.rstrip().endswith("[END]"):
        raise ValueError("Expected a complete 6.39 report")
    verdict = assess(text)
    if not verdict.startswith("HOST637_"):
        raise ValueError("Not a completed 6.39 network observation")
    result = {k: number(text, k) for k in (
        "startMs", "lwMs", "lwRxBlocks", "lwSubmitted", "lwFull", "lwNaMatch",
        "lwFragHead", "lwNonFirst", "lwSyn7000", "lwSaFull", "lwAccepted", "lwBytes"
    )}
    if result["lwFull"] > result["lwSubmitted"]:
        raise ValueError("More complete writes than submissions")
    # startSeqCount, ncmFirstStartMs and ncmLinkReadyMs belong to older paths.
    # The 6.39 loop does not fill them. Aggregate NA counts cannot order events.
    result.update(verdict=verdict, sd=text.splitlines()[0].endswith(" / SD"),
                  descriptorMatch=check_interface(text), firstReadArmedMs=None,
                  preStartUnicastConfirmed=None, postStartControlMessages=None,
                  declaredAddressMatchesLiveInterface=None)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        rows = [analyze(read_report(path)) for path in args.report]
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
