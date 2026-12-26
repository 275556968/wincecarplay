"""Per-datagram evidence for the 6.54 SD first-byte / reset diagnosis."""
PREFIX = "lwN654"
NAMES = ("Post", "Pay", "Rst")
COLS = "No Ms Flags Len Check Before Pos Input After Delivered Error Close".split()
ROWS = tuple(tuple(PREFIX + group + k for k in COLS) for group in NAMES)
FIELDS = tuple(k for row in ROWS for k in row)


def collect(lines, row):
    data = {}
    for keys in ROWS:
        group = row(keys[0])
        if group.keys() != set(keys):
            return None
        source = next(s for s in lines if s.startswith(keys[0]+"="))
        if len(source.split()) != len(keys):
            return None
        data.update(group)
    return data


def events(d):
    return {g: {k: d[PREFIX+g+k] for k in COLS} for g in NAMES}


def consistent(d):
    groups = events(d)
    count = d["lwN652PaySeg"] + d["lwN652Empty"]
    post = d["lwN652PostTarget"]
    by_no = {}
    for name, v in groups.items():
        no = v["No"]
        if name == "Post":
            if (no and not post) or (not no and post > d["lwN652BadHeader"]):
                return False
            if no and v["Ms"] < d["lwN652AcceptMs"]:
                return False
        if name == "Rst":
            if bool(no) != bool(d["lwN652Rst"]) or (no and not (v["Flags"] & 4)):
                return False
        if name == "Pay":
            if bool(no) != bool(d["lwN652PaySeg"]):
                return False
            if v["Ms"] != d["lwN652FirstPayMs"] or v["Len"] != d["lwN652FirstPayLen"]:
                return False
        if not no:
            if any(v.values()):
                return False
            continue
        if (no > count or v["Ms"] > d["lwN652LastTargetMs"] or v["Flags"] > 255
                or v["Flags"] & ~d["lwN648TcpFlags"] or v["Len"] > d["lwN648TcpMaxPay"]
                or v["Check"] not in (1, 2) or v["Input"] not in (1, 2)
                or max(v["Before"], v["After"]) > 10 or v["Pos"] > 3
                or bool(v["Before"]) != bool(v["Pos"]) or v["Delivered"] > d["lwBytes"]
                or v["Error"] > 2 or (v["Error"] and not d["lwN652Lost"])
                or v["Close"] > min(1, d["lwN652PeerClose"])):
            return False
        if not d["lwN652BadHeader"] and post:
            # Each valid target entry increments the same ordinal once.
            if groups["Post"]["No"] != count - post + 1:
                return False
            if no >= groups["Post"]["No"] and (
                    (not v["Before"] and not d["lwN652PostUnmatched"])
                    or (v["Len"] and not d["lwN652PostPay"])):
                return False
        if no == count and not d["lwN652BadHeader"] and v["Ms"] != d["lwN652LastTargetMs"]:
            return False
        if v["Len"] and not 0 < groups["Pay"]["No"] <= no:
            return False
        if v["Flags"] & 4 and not 0 < groups["Rst"]["No"] <= no:
            return False
        if by_no.setdefault(no, v) != v:
            return False
    order = [by_no[n]["Ms"] for n in sorted(by_no)]
    return order == sorted(order)


def details(report):
    data = {k: int(n) for k,n in (s.split("=",1) for s in report.split()
            if s.startswith(PREFIX) and "=" in s) if k in FIELDS}
    out = []
    for name, v in events(data).items():
        if not v["No"]:
            out.append(name + "=NOT_SEEN")
            continue
        if v["Error"] == 1:
            status = "STACK_RESET_CALLBACK"
        elif v["Error"]:
            status = "OTHER_ERROR_CALLBACK"
        elif v["Input"] != 1:
            status = "INPUT_ERROR"
        elif v["Check"] == 2:
            status = "CHECKSUM_MISMATCH"
        elif not v["Before"]:
            status = "NO_ACTIVE_MATCH_BEFORE"
        elif v["Flags"] & 4:
            status = "RST_NO_RESET_CALLBACK"
        elif v["Delivered"]:
            status = "APP_BYTES_DELIVERED"
        else:
            status = "NO_APP_BYTES_THIS_INPUT"
        out.append(f"{name}={status} " + " ".join(f"{k}={n}" for k,n in v.items()))
    return "\n".join(out)
