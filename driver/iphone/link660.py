"""6.60 transport only: pump-relative times, structural frame classes, no raw traffic."""
PREFIX = "lwN660"
ROWS = tuple(tuple(PREFIX + k for k in names.split()) for names in (
    "Mode Skip First6 First6Ms DadMs UsMs NaQMs NaFullMs ArpMs V4Ms DhcpMs",
    "PreSyn6 PreSynUs PreSynNa PreSynV4 PreSynArp PreSynDhcp",
    "SaQ SaQMs Sa2Ms SaLastMs AckSeen AckMs AckData SaAtAck SynAtAck SaAtAccept SynAtAccept",
))
FIELDS = tuple(k for keys in ROWS for k in keys)
FIRST6 = ("none", "NS-DAD", "NS-for-us", "NS-other", "NA", "RS", "ICMP6-other",
          "UDP", "TCP", "other")


def collect(lines, row):
    data = {}
    for keys in ROWS:
        group = row(keys[0])
        if group.keys() != set(keys):
            return None
        source = next(line for line in lines if line.startswith(keys[0] + "="))
        if len(source.split()) != len(keys):
            return None
        data.update(group)
    return data


def consistent(d):
    """Reject contradictory evidence without requiring an answer or a first byte."""
    a = {k[len(PREFIX):]: d[k] for k in FIELDS}
    if not a["Mode"]:
        # A failure before the pump was started leaves the extension zeroed.
        return not any(a.values()) and not d["lwTPumpCalls"] and not d["lwRxBlocks"]
    if a["Mode"] != 1 or a["Skip"] > 1 or a["Skip"] != d["lwPhoneSeen"] or d["lwNsSent"]:
        return False
    if d["lwStartRetry"] > 2 or d["lwN658WindowMs"] != 60000:
        return False
    if a["First6"] >= len(FIRST6) or (a["First6"] and not d["lwFrIPv6"]):
        return False
    if not a["First6"] and (a["Skip"] or a["PreSyn6"]):
        return False
    # Check categorical evidence but allow a tick of zero as a valid first observation.
    if a["First6"] == 1 and (not d["lwN657NsDad"] or a["DadMs"] != a["First6Ms"]):
        return False
    if a["First6"] == 2 and (not d["lwN657NsForUs"] or a["UsMs"] != a["First6Ms"]):
        return False
    if a["AckSeen"] > 1 or a["AckData"] > a["AckSeen"]:
        return False
    syn, sa = d["lwSyn7000"], d["lwSaFull"]
    if sa > a["SaQ"] or d["lwNaFull"] > d["lwN657NaQueued"]:
        return False
    if a["PreSynDhcp"] > a["PreSynV4"] or a["PreSynUs"] > a["PreSyn6"]:
        return False
    for name, total in (("6", "lwFrIPv6"), ("Us", "lwN657NsForUs"), ("Na", "lwNaFull"),
                        ("V4", "lwN647Ipv4"), ("Arp", "lwN647Arp"), ("Dhcp", "lwN647V4Dhcp")):
        pre = a["PreSyn" + name]
        if pre > d[total] or (not syn and name != "6" and pre != d[total]):
            return False
    if syn and (not a["First6"] or a["PreSyn6"] + syn > d["lwFrIPv6"]):
        return False
    for key, present in (("First6Ms", a["First6"]), ("UsMs", d["lwN657NsForUs"]),
                         ("DadMs", d["lwN657NsDad"]), ("NaQMs", d["lwN657NaQueued"]),
                         ("NaFullMs", d["lwNaFull"]), ("ArpMs", d["lwN647Arp"]),
                         ("V4Ms", d["lwN647Ipv4"]), ("DhcpMs", d["lwN647V4Dhcp"]),
                         ("SaQMs", a["SaQ"]), ("Sa2Ms", sa >= 2), ("SaLastMs", sa),
                         ("AckMs", a["AckSeen"])):
        if a[key] > d["lwMs"] or (a[key] and not present):
            return False
    if d["lwNaFull"] and a["NaFullMs"] < a["NaQMs"]:
        return False
    if sa and not (a["SaQMs"] <= a["Sa2Ms" if sa >= 2 else "SaLastMs"] <= a["SaLastMs"]):
        return False
    for kind, present in (("Ack", a["AckSeen"]), ("Accept", d["lwAccepted"])):
        ns, na = a["SynAt"+kind], a["SaAt"+kind]
        if ns > syn or na > sa or bool(ns) != bool(present) or (na and not present):
            return False
    return True


def phase(d):
    """Furthest positively observed transport stage, not the cause of a pause."""
    if d["lwBytes"]:
        return "APP_DATA"
    if d["lwAccepted"]:
        return "ACCEPTED_NO_DATA"
    if not d["lwSyn7000"]:
        return "NO_TARGET_SYN"
    if not d["lwN660SaQ"]:
        return "SYN_NO_SA_QUEUE"
    if not d["lwSaFull"]:
        return "SA_NO_FULL_WRITE"
    if not d["lwN660AckSeen"]:
        return "SA_WRITTEN_NO_ACK"
    return "PORT_ACK_NO_ACCEPT"


def details(report):
    # Called only for reports which passed the common numeric parser. Old
    # timing640 values are post-startup-origin, not pump-relative.
    d = {k: int(v) for k, v in (t.split("=", 1) for t in report.split()
         if t.startswith("lw") and "=" in t) if v.isascii() and v.isdecimal() and len(v) <= 10}
    if not set(FIELDS) <= d.keys():
        return "link660=INCOMPLETE"
    a = {k[len(PREFIX):]: d[k] for k in FIELDS}
    if not a["Mode"]:
        return "link660=NOT_STARTED"
    if not d["lwTFlags"] & (1 << 2):
        return "link660=START_NOT_OBSERVED"
    delta = d["lwTPumpMs"] - d["lwTStartAtMs"]

    def when(ms, present):
        return str(ms + delta) if present else "-"

    def host(name, bit):
        return str(d["lwT"+name+"Ms"] - d["lwTStartAtMs"]) if d["lwTFlags"] & (1 << bit) else "-"

    return (
        f"link660=peer-first phase={phase(d)} skip={a['Skip']} first6={FIRST6[a['First6']]} "
        f"preSyn(us/na/v4/v6)={a['PreSynUs']}/{a['PreSynNa']}/{a['PreSynV4']}/{a['PreSyn6']} "
        f"saAtAck={a['SaAtAck']} saAtAccept={a['SaAtAccept']} ackWithData={a['AckData']}\n"
        f"sinceStartMs first6={when(a['First6Ms'],a['First6'])} dad={when(a['DadMs'],d['lwN657NsDad'])} "
        f"us={when(a['UsMs'],d['lwN657NsForUs'])} naQ={when(a['NaQMs'],d['lwN657NaQueued'])} "
        f"naUsb={when(a['NaFullMs'],d['lwNaFull'])} syn={host('Syn',12)} "
        f"saQ={when(a['SaQMs'],a['SaQ'])} saUsb={host('Sa',13)} "
        f"sa2Usb={when(a['Sa2Ms'],d['lwSaFull'] >= 2)} portAck={when(a['AckMs'],a['AckSeen'])} "
        f"accept={host('Accepted',14)} data={host('Data',15)}"
    )
