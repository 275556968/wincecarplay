"""6.62 SYN-ACK integrity, USB IN re-arm gap and 4-way ACK attribution helpers."""

PREFIX = "lw62"
ROWS = (
    tuple(PREFIX + k for k in (
        "Sa0F", "Sa1F", "Sa2F", "Sa2Ms", "InGapMax", "InCnt", "RxCat", "WinMs",
    )),
    tuple(PREFIX + k for k in (
        "TcpAny", "TcpMatch", "AckCand", "AckIn", "AckMs", "TcpFlg", "AckF", "OutCnt",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

# Bit definitions matching net633/link662.h
S662_QUEUED = 1 << 0
S662_SUB_OK = 1 << 1
S662_USB_OK = 1 << 2
S662_USB_FAIL = 1 << 3
S662_ETH_OK = 1 << 4
S662_IP_OK = 1 << 5
S662_PORT_OK = 1 << 6
S662_ACK_OK = 1 << 7
S662_CSUM_OK = 1 << 8
S662_NCM_OK = 1 << 9
S662_RETX_SAME = 1 << 10
S662_IN_REARM_OK = 1 << 11
S662_Q2S_SHIFT = 12
S662_GAP_SHIFT = 20
S662_PAD_SHIFT = 28

A662_SYN_SEEN = 1 << 0
A662_WIN_ACC = 1 << 1
A662_WIN_GONE = 1 << 2
A662_CAND_SEEN = 1 << 3
A662_CAND_WRONG_TUP = 1 << 4
A662_CAND_WRONG_SEQ = 1 << 5
A662_CAND_BAD_CSUM = 1 << 6
A662_CAND_INPUT_OK = 1 << 7
A662_CAND_AFTER_GONE = 1 << 8
A662_SYN_RETX = 1 << 9
A662_RST_SEEN = 1 << 10
A662_FIN_SEEN = 1 << 11
A662_SA_OVERFLOW = 1 << 12
A662_GAP_SA0 = 1 << 13
A662_GAP_SA1 = 1 << 14
A662_GAP_SA2 = 1 << 15
A662_KNOWN_MASK = (1 << 16) - 1

PAD_NAMES = {0: "norm", 1: "pad512", 2: "anom"}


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


def _sa_slot_consistent(f):
    if not (f & S662_QUEUED):
        return f == 0
    if (f & S662_USB_OK) and (f & S662_USB_FAIL):
        return False
    if (f & (S662_USB_OK | S662_USB_FAIL)) and not (f & S662_SUB_OK):
        return False
    if (f & S662_IN_REARM_OK) and not (f & (S662_USB_OK | S662_USB_FAIL)):
        return False
    if (f & S662_RETX_SAME) and not (f & S662_NCM_OK):
        return False
    pad_kind = (f >> S662_PAD_SHIFT) & 0xf
    if (f & S662_SUB_OK) and pad_kind not in (0, 1, 2):
        return False
    return True


def consistent(d):
    af = d[f"{PREFIX}AckF"]
    if af & ~A662_KNOWN_MASK:
        return False
    syn_seen = bool(af & A662_SYN_SEEN)
    if "lwSyn7000" in d and syn_seen != (d["lwSyn7000"] > 0):
        return False
    if not syn_seen:
        return all(d[k] == 0 for k in FIELDS)
    if (af & A662_WIN_ACC) and (af & A662_WIN_GONE):
        return False
    if "lwAccepted" in d and bool(af & A662_WIN_ACC) != (d["lwAccepted"] > 0):
        return False
    if not (af & (A662_WIN_ACC | A662_WIN_GONE)) and d[f"{PREFIX}WinMs"] != 0:
        return False
    sa = [d[f"{PREFIX}Sa{i}F"] for i in range(3)]
    for f in sa:
        if not _sa_slot_consistent(f):
            return False
    if (sa[1] & S662_QUEUED) and not (sa[0] & S662_QUEUED):
        return False
    if (sa[2] & S662_QUEUED) and not (sa[1] & S662_QUEUED):
        return False
    if (af & A662_SA_OVERFLOW) and not (sa[2] & S662_QUEUED):
        return False
    if not (sa[2] & S662_USB_OK) and d[f"{PREFIX}Sa2Ms"] != 0:
        return False
    if d[f"{PREFIX}TcpMatch"] > d[f"{PREFIX}TcpAny"]:
        return False
    if d[f"{PREFIX}AckCand"] > d[f"{PREFIX}TcpAny"]:
        return False
    if d[f"{PREFIX}AckIn"] > d[f"{PREFIX}AckCand"]:
        return False
    if bool(af & A662_CAND_SEEN) != (d[f"{PREFIX}AckCand"] > 0):
        return False
    if not (af & A662_CAND_SEEN) and d[f"{PREFIX}AckMs"] != 0:
        return False
    if bool(af & A662_CAND_INPUT_OK) != (d[f"{PREFIX}AckIn"] > 0):
        return False
    out_cnt = d[f"{PREFIX}OutCnt"]
    sa_q = out_cnt & 0xff
    sa_sub = (out_cnt >> 8) & 0xff
    sa_ok = (out_cnt >> 16) & 0xff
    if sa_sub > sa_q or sa_ok > sa_sub:
        return False
    q_slots = sum(1 for f in sa if f & S662_QUEUED)
    if not (af & A662_SA_OVERFLOW) and sa_q != q_slots:
        return False
    return True


def ack_stage(d):
    af = d.get(f"{PREFIX}AckF", 0)
    if not (af & A662_SYN_SEEN):
        return "NO_SYN"
    if d.get("lwAccepted", 0) or (af & A662_WIN_ACC):
        if d.get("lwBytes", 0) > 0:
            return "APP_DATA"
        return "ACCEPTED_NO_DATA"
    if d.get(f"{PREFIX}AckIn", 0) > 0:
        return "ACK_MATCHED_NO_ACCEPT"
    if d.get(f"{PREFIX}AckCand", 0) > 0:
        return "ACK_UNMATCHED"
    return "NO_ACK_SEEN"


def _time_base(d):
    if (d.get("lwTFlags", 0) & (1 << 2)) and "lwTPumpMs" in d and "lwTStartAtMs" in d:
        return d["lwTPumpMs"] - d["lwTStartAtMs"], "sinceStartMs"
    return 0, "fromPumpMs"


def _fmt_sa(idx, f, sa2_ms, delta):
    if not (f & S662_QUEUED):
        return f"sa{idx}=none"
    wire = (
        f"e={int(bool(f & S662_ETH_OK))}"
        f",i={int(bool(f & S662_IP_OK))}"
        f",p={int(bool(f & S662_PORT_OK))}"
        f",a={int(bool(f & S662_ACK_OK))}"
        f",c={int(bool(f & S662_CSUM_OK))}"
        f",n={int(bool(f & S662_NCM_OK))}"
        f",r={int(bool(f & S662_RETX_SAME))}"
    )
    pad = PAD_NAMES.get((f >> S662_PAD_SHIFT) & 0xf, "?")
    q2s = (f >> S662_Q2S_SHIFT) & 0xff
    gap = (f >> S662_GAP_SHIFT) & 0xff
    usb = "usbOk" if (f & S662_USB_OK) else ("usbFail" if (f & S662_USB_FAIL) else ("subOk" if (f & S662_SUB_OK) else "qOnly"))
    if idx == 2 and (f & S662_USB_OK):
        usb += f"@{sa2_ms + delta}"
    rearm = f"inGap={gap}ms" if (f & S662_IN_REARM_OK) else "inGap=-"
    return f"sa{idx}({usb},{wire},pad={pad},q2s={q2s}ms,{rearm})"


def details(text):
    d = {}
    for line in text.lstrip("\ufeff").splitlines():
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if v.isascii() and v.isdecimal():
                    d[k] = int(v)
    delta, base = _time_base(d)
    af = d.get(f"{PREFIX}AckF", 0)
    sa_parts = [
        _fmt_sa(i, d.get(f"{PREFIX}Sa{i}F", 0), d.get(f"{PREFIX}Sa2Ms", 0), delta)
        for i in range(3)
    ]
    out_cnt = d.get(f"{PREFIX}OutCnt", 0)
    in_cnt = d.get(f"{PREFIX}InCnt", 0)
    rx_cat = d.get(f"{PREFIX}RxCat", 0)
    tcp_flg = d.get(f"{PREFIX}TcpFlg", 0)
    win_end = (
        f"acc@{d.get(f'{PREFIX}WinMs', 0) + delta}" if (af & A662_WIN_ACC)
        else f"gone@{d.get(f'{PREFIX}WinMs', 0) + delta}" if (af & A662_WIN_GONE)
        else "open"
    )
    ack_ms = str(d.get(f"{PREFIX}AckMs", 0) + delta) if (af & A662_CAND_SEEN) else "-"
    reasons = []
    if af & A662_CAND_WRONG_TUP:
        reasons.append("wrongTup")
    if af & A662_CAND_WRONG_SEQ:
        reasons.append("wrongSeq")
    if af & A662_CAND_BAD_CSUM:
        reasons.append("badCsum")
    if af & A662_CAND_AFTER_GONE:
        reasons.append("afterGone")
    if af & A662_SYN_RETX:
        reasons.append("synRetx")
    if af & A662_RST_SEEN:
        reasons.append("rst")
    if af & A662_FIN_SEEN:
        reasons.append("fin")
    reason_str = ",".join(reasons) if reasons else "none"
    line0 = (
        f"sa662 {' | '.join(sa_parts)} "
        f"out(q/sub/ok/oth)={out_cnt & 0xff}/{(out_cnt >> 8) & 0xff}/{(out_cnt >> 16) & 0xff}/{(out_cnt >> 24) & 0xff} "
        f"inGapMax={d.get(f'{PREFIX}InGapMax', 0)}ms base={base}"
    )
    line1 = (
        f"ack662 stage={ack_stage(d)} win={win_end} "
        f"in(ok/err/data)={in_cnt & 0xfff}/{(in_cnt >> 12) & 0x3ff}/{(in_cnt >> 22) & 0x3ff} "
        f"rx(v6/n6/icmp/oth)={rx_cat & 0xff}/{(rx_cat >> 8) & 0xff}/{(rx_cat >> 16) & 0xff}/{(rx_cat >> 24) & 0xff} "
        f"tcp(any/match/cand/in)={d.get(f'{PREFIX}TcpAny', 0)}/{d.get(f'{PREFIX}TcpMatch', 0)}/"
        f"{d.get(f'{PREFIX}AckCand', 0)}/{d.get(f'{PREFIX}AckIn', 0)} "
        f"ackMs={ack_ms} flags(m/u)=0x{tcp_flg & 0xff:02x}/0x{(tcp_flg >> 8) & 0xff:02x} "
        f"ext={(tcp_flg >> 16) & 0xff} ncmErr={(tcp_flg >> 24) & 0xff} note={reason_str} base={base}"
    )
    return line0 + "\n" + line1
