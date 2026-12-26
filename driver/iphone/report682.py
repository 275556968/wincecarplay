"""Read-only 6.82 port-7003 TCP stall & feed680 NCM tail diagnostics report checker.

Extends report681 (single-touch + visible-exit + lossless compact trace + hwvid-recover + 120s)
with two lwN682* integer telemetry rows placed between lwN680Flags= and lwV680Flags=.
Zero raw payload, zero keys, strict mixed-version isolation.
"""
if __package__:
    from . import report681
else:
    import report681

PREFIX = "CEProbe 6.82 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 stall-diag + single-touch + visible-exit + hwvid-recover + 120s / SD"
VERDICT = "SD682_STALL_DIAG_120S"
BAD_CODE = "SD682_INCONSISTENT"
FOOTER = report681.FOOTER

_ROW0_KEYS = (
    "lwN682ScrSegTotal",
    "lwN682ScrSegInOrder",
    "lwN682ScrSegBehind",
    "lwN682ScrSegAhead",
    "lwN682ScrSegNoPcb",
    "lwN682ScrInOrderDrop",
    "lwN682ScrInputErr",
    "lwN682ScrOoseqHit",
    "lwN682ScrFirstStallMs",
    "lwN682ScrLastStallMs",
    "lwN682ScrLastDelta",
    "lwN682ScrLastInfo",
)

_ROW1_KEYS = (
    "lwN682NcmDropNoNcmh",
    "lwN682NcmDropFound",
    "lwN682NcmDropBadNtb",
    "lwN682NcmDropOverflow",
    "lwN682NcmDropBadHdr",
    "lwN682NcmBadMask",
    "lwN682NcmMaxUsbBytes",
    "lwN682NcmMaxTailUsb",
    "lwN682NcmMaxTailPrev",
    "lwN682NcmMaxTailKind",
)

_DIR_NAMES = {
    0: "NONE",
    1: "INORDER_DROP",
    2: "BEHIND",
    3: "AHEAD",
    4: "NO_PCB",
}

_TAIL_KIND_NAMES = {
    0: "NONE",
    1: "ALL_ZERO",
    2: "NZ_OTHER",
    3: "NCMH_BAD",
    4: "NDP_SIG",
    5: "ZERO_LEAD",
    6: "IPV6_ETH",
}


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _parse_kv_row(line, expected_keys, label):
    toks = line.split()
    _require(len(toks) == len(expected_keys), f"{label}-width")
    out = {}
    for tok, key in zip(toks, expected_keys):
        k, eq, v = tok.partition("=")
        _require(eq == "=" and k == key, f"{label}-key")
        _require(v.isascii() and v.isdecimal() and len(v) <= 10, f"{label}-val")
        num = int(v)
        _require(num <= 0xffffffff, f"{label}-range")
        out[key] = num
    return out


def _parse_n682_rows(lines):
    n680_idx = [i for i, l in enumerate(lines) if l.startswith("lwN680Flags=")]
    v680_idx = [i for i, l in enumerate(lines) if l.startswith("lwV680Flags=")]
    _require(len(n680_idx) == 1 and len(v680_idx) == 1, "n682-anchors")
    start = n680_idx[0] + 1
    end = start + 2
    _require(end == v680_idx[0], "n682-row-placement")

    for i, line in enumerate(lines):
        if start <= i < end:
            continue
        _require(not line.lstrip().startswith("lwN682"), "n682-duplicate-or-stray")

    vals = {}
    vals.update(_parse_kv_row(lines[start], _ROW0_KEYS, "n682-row0"))
    vals.update(_parse_kv_row(lines[start + 1], _ROW1_KEYS, "n682-row1"))
    return vals, start, end


def _validate_n682(v, cross):
    tot = v["lwN682ScrSegTotal"]
    in_ord = v["lwN682ScrSegInOrder"]
    behind = v["lwN682ScrSegBehind"]
    ahead = v["lwN682ScrSegAhead"]
    no_pcb = v["lwN682ScrSegNoPcb"]
    in_drop = v["lwN682ScrInOrderDrop"]
    in_err = v["lwN682ScrInputErr"]
    ooseq = v["lwN682ScrOoseqHit"]
    first_ms = v["lwN682ScrFirstStallMs"]
    last_ms = v["lwN682ScrLastStallMs"]
    last_delta = v["lwN682ScrLastDelta"]
    last_info = v["lwN682ScrLastInfo"]
    last_dir = (last_info >> 24) & 0xff

    _require(tot == in_ord + behind + ahead + no_pcb, "n682-scr-seg-sum")
    _require(in_drop <= in_ord, "n682-scr-indrop-exceeds-inorder")
    _require(in_err <= tot, "n682-scr-inerr-exceeds-total")
    _require(ooseq <= tot, "n682-scr-ooseq-exceeds-total")
    _require((first_ms > 0) == (last_ms > 0), "n682-scr-stall-ms-pair")

    stall_events = behind + ahead + no_pcb + in_drop
    if stall_events == 0:
        _require(first_ms == 0 and last_ms == 0 and last_delta == 0 and last_info == 0,
                 "n682-scr-stall-nonzero-without-event")
    if in_drop > 0:
        _require(first_ms > 0, "n682-scr-indrop-missing-stall-ms")
    if first_ms > 0:
        _require(first_ms <= last_ms, "n682-scr-stall-ms-order")
        _require(last_dir in (1, 2, 3, 4), "n682-scr-last-dir")

    drops = (
        v["lwN682NcmDropNoNcmh"]
        + v["lwN682NcmDropFound"]
        + v["lwN682NcmDropBadNtb"]
        + v["lwN682NcmDropOverflow"]
        + v["lwN682NcmDropBadHdr"]
    )
    _require(drops == cross["lwN680Resyncs"], "n682-ncm-drops-mismatch-resyncs")
    _require(v["lwN682NcmBadMask"] <= 0xff, "n682-ncm-bad-mask-range")
    _require((v["lwN682NcmBadMask"] > 0) == (v["lwN682NcmDropBadNtb"] > 0), "n682-ncm-bad-mask-presence")

    tail_kind = v["lwN682NcmMaxTailKind"]
    _require(tail_kind <= 6, "n682-ncm-tail-kind-range")
    _require(v["lwN682NcmMaxTailUsb"] <= v["lwN682NcmMaxUsbBytes"], "n682-ncm-tail-usb-exceeds-max")
    _require((tail_kind > 0) == (cross["lwTail"] > 0), "n682-ncm-tail-kind-presence")
    if tail_kind == 0:
        _require(v["lwN682NcmMaxTailUsb"] == 0 and v["lwN682NcmMaxTailPrev"] == 0,
                 "n682-ncm-tail-meta-without-tail")


def summary(lines, lab_fields, *, details=False):
    if not lines:
        return "WRONG_VERSION"
    if lines[0] != HEADER:
        return "MIXED_REPORT" if lines[0].startswith(PREFIX) else "WRONG_VERSION"
    if any(line.lstrip().startswith("CEProbe ") for line in lines[1:]) or any(
            token.partition("=")[0] in lab_fields for line in lines for token in line.split() if "=" in token):
        return "MIXED_REPORT"
    if lines[-1] != "[END]" or sum(line.strip() == "[END]" for line in lines) != 1:
        return "INCOMPLETE"
    if len(lines) < 3 or lines[-2] != FOOTER:
        return BAD_CODE + ("\nreason=footer-mismatch" if details else "")

    try:
        n682, n_start, n_end = _parse_n682_rows(lines)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    base_lines = [report681.HEADER] + [
        line for idx, line in enumerate(lines)
        if idx != 0 and not (n_start <= idx < n_end)
    ]
    base_out = report681.summary(base_lines, lab_fields, details=True)
    base_parts = base_out.splitlines()
    base_verdict = base_parts[0]
    if base_verdict != report681.VERDICT:
        if base_verdict == report681.BAD_CODE:
            return "\n".join([BAD_CODE] + base_parts[1:]) if details else BAD_CODE
        return base_verdict

    cross = report681._extract_kv(lines, ("lwN680Flags=", "lwRxPad="))
    try:
        _require("lwN680Resyncs" in cross and "lwTail" in cross, "n682-cross-missing")
        _validate_n682(n682, cross)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    if not details:
        return VERDICT

    last_info = n682["lwN682ScrLastInfo"]
    last_dir = _DIR_NAMES.get((last_info >> 24) & 0xff, "UNK")
    last_flags = (last_info >> 16) & 0xff
    last_pay = last_info & 0xffff
    tail_kind = _TAIL_KIND_NAMES.get(n682["lwN682NcmMaxTailKind"], "UNK")

    out_lines = list(base_parts)
    out_lines[0] = VERDICT
    out_lines.append(
        f"stall682 segs(tot/in/beh/ahd/nopcb)="
        f"{n682['lwN682ScrSegTotal']}/{n682['lwN682ScrSegInOrder']}/"
        f"{n682['lwN682ScrSegBehind']}/{n682['lwN682ScrSegAhead']}/{n682['lwN682ScrSegNoPcb']} "
        f"inDrop={n682['lwN682ScrInOrderDrop']} inErr={n682['lwN682ScrInputErr']} "
        f"ooseqHit={n682['lwN682ScrOoseqHit']} "
        f"stallMs={report681._fmt_ms(n682['lwN682ScrFirstStallMs'])}/{report681._fmt_ms(n682['lwN682ScrLastStallMs'])} "
        f"lastDir={last_dir} lastDelta={n682['lwN682ScrLastDelta']} "
        f"lastFlags=0x{last_flags:02x} lastPay={last_pay}"
    )
    out_lines.append(
        f"ncm682 drop(noNcmh/found/badNtb/ovf/badHdr)="
        f"{n682['lwN682NcmDropNoNcmh']}/{n682['lwN682NcmDropFound']}/"
        f"{n682['lwN682NcmDropBadNtb']}/{n682['lwN682NcmDropOverflow']}/{n682['lwN682NcmDropBadHdr']} "
        f"badMask=0x{n682['lwN682NcmBadMask']:02x} maxUsb={n682['lwN682NcmMaxUsbBytes']} "
        f"maxTail(usb={n682['lwN682NcmMaxTailUsb']},prev={n682['lwN682NcmMaxTailPrev']},kind={tail_kind})"
    )
    return "\n".join(out_lines)
