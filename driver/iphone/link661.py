"""6.61 per-NS attribution and post-accept visibility boundary report helpers."""

PREFIX = "lw61"
ROWS = (
    tuple(PREFIX + k for k in (
        "Ns0Ms", "Ns0F", "Ns0Opt", "Ns0NaMs",
        "Ns1Ms", "Ns1F", "Ns1Opt", "Ns1NaMs", "NsMore",
    )),
    tuple(PREFIX + k for k in (
        "PreV6Ms", "PreN6Ms", "PostV6Ms", "PostN6Ms", "PostN6LMs",
        "PostNcmErr", "PostInDrop", "PostV6In", "PostTcpRx", "PostAppRx", "PostF",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

# Bit masks matching net633/link661.h
N661_SEEN = 1 << 0
N661_DST_SHIFT = 1
N661_HOP_OK = 1 << 3
N661_CODE_OK = 1 << 4
N661_CSUM_OK = 1 << 5
N661_OPTLEN_OK = 1 << 6
N661_HAS_SLLA = 1 << 7
N661_SLLA_LEN_OK = 1 << 8
N661_SLLA_EQ_ETH = 1 << 9
N661_HAS_OTHER = 1 << 10
N661_PBUF_OK = 1 << 11
N661_INPUT_OK = 1 << 12
N661_NA_QUEUED = 1 << 13
N661_NA_USB_OK = 1 << 14
N661_NA_USB_FAIL = 1 << 15
N661_MULTI_FRAME = 1 << 16
N661_AFTER_SYN = 1 << 17
N661_AFTER_ACC = 1 << 18
N661_HAD_EXT = 1 << 19
N661_NA_AMBIG = 1 << 20
N661_KNOWN_MASK = (1 << 21) - 1

P661_PRE_V6 = 1 << 0
P661_PRE_N6 = 1 << 1
P661_POST_V6 = 1 << 2
P661_POST_N6 = 1 << 3
P661_POST_TCPPAY = 1 << 4
P661_POST_APP = 1 << 5
P661_POST_CLOSED = 1 << 6
P661_POST_TX = 1 << 7
P661_ERR_SHIFT = 8
P661_DROP_SHIFT = 12
P661_KNOWN_MASK = (1 << 16) - 1

DST_NAMES = {0: "other", 1: "our-ucast", 2: "our-solnode", 3: "other-mcast"}
DROP_NAMES = {0: "none", 1: "v6-hdr", 2: "v6-plen", 3: "pbuf", 4: "input", 5: "unk-eth"}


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


def _ns_slot_consistent(d, idx):
    f = d[f"{PREFIX}Ns{idx}F"]
    ms = d[f"{PREFIX}Ns{idx}Ms"]
    opt = d[f"{PREFIX}Ns{idx}Opt"]
    na_ms = d[f"{PREFIX}Ns{idx}NaMs"]
    if f & ~N661_KNOWN_MASK:
        return False
    seen = bool(f & N661_SEEN)
    if not seen:
        return f == 0 and ms == 0 and opt == 0 and na_ms == 0
    if (opt & 0xffff) < 24:
        return False
    if (f & N661_SLLA_LEN_OK) and not (f & N661_HAS_SLLA):
        return False
    if (f & N661_SLLA_EQ_ETH) and not (f & N661_SLLA_LEN_OK):
        return False
    if (f & N661_INPUT_OK) and not (f & N661_PBUF_OK):
        return False
    if (f & N661_NA_QUEUED) and not (f & N661_PBUF_OK):
        return False
    if (f & N661_NA_USB_OK) and (f & N661_NA_USB_FAIL):
        return False
    if (f & (N661_NA_USB_OK | N661_NA_USB_FAIL)) and not (f & N661_NA_QUEUED):
        return False
    if not (f & N661_NA_USB_OK) and na_ms != 0:
        return False
    if (f & N661_NA_USB_OK) and na_ms < ms:
        return False
    return True


def consistent(d):
    if not _ns_slot_consistent(d, 0) or not _ns_slot_consistent(d, 1):
        return False
    f0 = d[f"{PREFIX}Ns0F"]
    f1 = d[f"{PREFIX}Ns1F"]
    s0 = int(bool(f0 & N661_SEEN))
    s1 = int(bool(f1 & N661_SEEN))
    more = d[f"{PREFIX}NsMore"]
    if s1 and not s0:
        return False
    if more and not s1:
        return False
    if s0 and s1 and d[f"{PREFIX}Ns1Ms"] < d[f"{PREFIX}Ns0Ms"]:
        return False
    if "lwN657NsForUs" in d and s0 + s1 + more != d["lwN657NsForUs"]:
        return False

    pf = d[f"{PREFIX}PostF"]
    if pf & ~P661_KNOWN_MASK:
        return False
    if not (pf & P661_PRE_V6) and d[f"{PREFIX}PreV6Ms"] != 0:
        return False
    if not (pf & P661_PRE_N6) and d[f"{PREFIX}PreN6Ms"] != 0:
        return False
    if not (pf & P661_POST_V6) and d[f"{PREFIX}PostV6Ms"] != 0:
        return False
    if not (pf & P661_POST_N6) and (d[f"{PREFIX}PostN6Ms"] != 0 or d[f"{PREFIX}PostN6LMs"] != 0):
        return False
    if (pf & P661_POST_N6) and d[f"{PREFIX}PostN6LMs"] < d[f"{PREFIX}PostN6Ms"]:
        return False

    post_v6 = d.get("lwN648PostAccV6", 0)
    post_nonip = d.get("lwN648PostAccNonIP", 0)
    if bool(pf & P661_POST_V6) != (post_v6 > 0):
        return False
    if bool(pf & P661_POST_N6) != (post_nonip > 0):
        return False
    if d[f"{PREFIX}PostV6In"] > post_v6:
        return False
    if d[f"{PREFIX}PostTcpRx"] > post_v6:
        return False
    if bool(pf & P661_POST_APP) != (d[f"{PREFIX}PostAppRx"] > 0):
        return False
    if "lwBytes" in d and (d["lwBytes"] > 0) != (d[f"{PREFIX}PostAppRx"] > 0):
        return False
    if not d.get("lwAccepted", 0):
        if any(d[PREFIX + k] for k in (
            "PostV6Ms", "PostN6Ms", "PostN6LMs",
            "PostNcmErr", "PostInDrop", "PostV6In", "PostTcpRx", "PostAppRx",
        )):
            return False
        if pf & (P661_POST_V6 | P661_POST_N6 | P661_POST_TCPPAY | P661_POST_APP | P661_POST_CLOSED | P661_POST_TX):
            return False
    return True


def _rel(ms, delta, present):
    if not present:
        return "-"
    return str(ms + delta)


def _fmt_ns(d, idx, delta):
    f = d[f"{PREFIX}Ns{idx}F"]
    if not (f & N661_SEEN):
        return f"ns{idx}=none"
    ms = d[f"{PREFIX}Ns{idx}Ms"] + delta
    opt = d[f"{PREFIX}Ns{idx}Opt"]
    icmp_len = opt & 0xffff
    opt0_t = (opt >> 24) & 0xff
    opt0_l = (opt >> 16) & 0xff
    dst = DST_NAMES.get((f >> N661_DST_SHIFT) & 3, "?")
    slla = "slla-ok" if (f & N661_SLLA_LEN_OK) else ("slla-bad" if (f & N661_HAS_SLLA) else "no-slla")
    if f & N661_SLLA_LEN_OK:
        slla += "(eq)" if (f & N661_SLLA_EQ_ETH) else "(diff)"
    checks = (
        f"hop={int(bool(f & N661_HOP_OK))}"
        f",code={int(bool(f & N661_CODE_OK))}"
        f",csum={int(bool(f & N661_CSUM_OK))}"
        f",opt={int(bool(f & N661_OPTLEN_OK))}"
    )
    if f & N661_NA_USB_OK:
        na_state = f"usbOk@{d[f'{PREFIX}Ns{idx}NaMs'] + delta}"
    elif f & N661_NA_USB_FAIL:
        na_state = "usbFail"
    elif f & N661_NA_QUEUED:
        na_state = "queuedNoUsb"
    else:
        na_state = "noNa"
    if f & N661_NA_AMBIG:
        na_state += "(ambig)"
    stack = f"pbuf={int(bool(f & N661_PBUF_OK))},in={int(bool(f & N661_INPUT_OK))}"
    opt_tag = f"len={icmp_len}" + (f"/opt0={opt0_t}:{opt0_l}" if (opt0_t or opt0_l) else "")
    return f"ns{idx}@{ms}ms({dst},{opt_tag},{slla},{checks},{stack},{na_state})"


def boundary_stage(d):
    if not d.get("lwAccepted", 0):
        return "NO_ACCEPT"
    if d[f"{PREFIX}PostAppRx"] > 0:
        return "APP_DELIVERED"
    if d[f"{PREFIX}PostTcpRx"] > 0:
        return "TCP_SEEN_NO_APP"
    if d[f"{PREFIX}PostV6In"] > 0:
        return "V6_IN_NO_TCP7000"
    if d.get("lwN648PostAccV6", 0) > 0:
        return "V6_SEEN_DROPPED"
    if d[f"{PREFIX}PostNcmErr"] > 0:
        return "NCM_ERR_NO_V6"
    if d.get("lwN648PostAccNonIP", 0) > 0:
        return "NONIP_ONLY_NO_V6"
    return "SILENT_POST_ACCEPT"


def time_base(d):
    """Align pump-relative timestamps to first-start origin when lwTFlags bit 2 is set."""
    if (d.get("lwTFlags", 0) & (1 << 2)) and "lwTPumpMs" in d and "lwTStartAtMs" in d:
        return d["lwTPumpMs"] - d["lwTStartAtMs"], "sinceStartMs"
    return 0, "fromPumpMs"


def details(text):
    d = {}
    for line in text.lstrip("\ufeff").splitlines():
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if v.isascii() and v.isdecimal():
                    d[k] = int(v)
    delta, base = time_base(d)
    pf = d.get(f"{PREFIX}PostF", 0)
    err_code = (pf >> P661_ERR_SHIFT) & 0xf
    drop_code = (pf >> P661_DROP_SHIFT) & 0xf
    line0 = (
        f"ns661 {_fmt_ns(d, 0, delta)} | {_fmt_ns(d, 1, delta)} "
        f"more={d.get(f'{PREFIX}NsMore', 0)} base={base}"
    )
    line1 = (
        f"post661 stage={boundary_stage(d)} "
        f"preLast(v6/n6)={_rel(d.get(f'{PREFIX}PreV6Ms', 0), delta, pf & P661_PRE_V6)}/"
        f"{_rel(d.get(f'{PREFIX}PreN6Ms', 0), delta, pf & P661_PRE_N6)} "
        f"post(v6/n6/n6Last)={_rel(d.get(f'{PREFIX}PostV6Ms', 0), delta, pf & P661_POST_V6)}/"
        f"{_rel(d.get(f'{PREFIX}PostN6Ms', 0), delta, pf & P661_POST_N6)}/"
        f"{_rel(d.get(f'{PREFIX}PostN6LMs', 0), delta, pf & P661_POST_N6)} "
        f"ncmErr={d.get(f'{PREFIX}PostNcmErr', 0)}(rc={err_code}) "
        f"drop={d.get(f'{PREFIX}PostInDrop', 0)}({DROP_NAMES.get(drop_code, '?')}) "
        f"v6In={d.get(f'{PREFIX}PostV6In', 0)} tcpRx={d.get(f'{PREFIX}PostTcpRx', 0)} "
        f"appRx={d.get(f'{PREFIX}PostAppRx', 0)} "
        f"pay={int(bool(pf & P661_POST_TCPPAY))} closed={int(bool(pf & P661_POST_CLOSED))} base={base}"
    )
    return line0 + "\n" + line1
