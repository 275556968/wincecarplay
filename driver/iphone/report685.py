"""Read-only 6.85 full-CarPlay report checker.

Extends report683 with:
- one lwN684* aggregate telemetry row between lwN683AudRxPkts= and lwV680Flags=
- one lwA684Cfg= UI/priority/pair-cache/exit aggregate row between lwA683Menu= and ncmMode=
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report683
else:
    import report683

PREFIX = "CEProbe 6.85 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 carplay + fast-dec + gop-guard + audio-fix + usb-install / SD"
VERDICT = "SD685_FULL_CARPLAY"
BAD_CODE = "SD685_INCONSISTENT"
FOOTER = "Full CarPlay diagnostics. Phone effect not measured."

_ROW0_KEYS = (
    "lwN684GopDrops",
    "lwN684ForceKfTx",
    "lwN684ChangeModesTx",
    "lwN684AudBufSz",
    "lwN684AudOwnerPhone",
    "lwN684PairFastTry",
    "lwN684PairFastOk",
    "lwN684PairFallback",
    "lwN684Flags",
)

_CFG_NAMES = (
    "SkipDeblock",
    "WorkerPrioOk",
    "AudPrioOk",
    "PairSaved",
    "PairWrote",
    "PairWiped",
    "TripleTapMenu",
    "SwipeMenu",
    "UnplugExits",
)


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


def _parse_n684_row(lines):
    r1_idx = [i for i, l in enumerate(lines) if l.startswith("lwN683AudRxPkts=")]
    v680_idx = [i for i, l in enumerate(lines) if l.startswith("lwV680Flags=")]
    _require(len(r1_idx) == 1 and len(v680_idx) == 1, "n684-anchors")
    pos = r1_idx[0] + 1
    _require(pos + 1 == v680_idx[0], "n684-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwN684"), "n684-duplicate-or-stray")

    return _parse_kv_row(lines[pos], _ROW0_KEYS, "n684-row0"), pos


def _parse_cfg_row(lines):
    m_idx = [i for i, l in enumerate(lines) if l.startswith("lwA683Menu=")]
    ncm_idx = [i for i, l in enumerate(lines) if l.startswith("ncmMode=")]
    _require(len(m_idx) == 1 and len(ncm_idx) == 1, "a684-anchors")
    pos = m_idx[0] + 1
    _require(pos + 1 == ncm_idx[0], "a684-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwA684"), "a684-duplicate-or-stray")

    line = lines[pos]
    _require(line.startswith("lwA684Cfg="), "a684-prefix")
    raw = line[len("lwA684Cfg="):]
    _require(raw and (" " not in raw) and ("\t" not in raw), "a684-format")
    parts = raw.split(",")
    _require(len(parts) == len(_CFG_NAMES), "a684-width")
    vals = {}
    for name, part in zip(_CFG_NAMES, parts):
        _require(part.isascii() and part.isdecimal() and len(part) <= 10, "a684-val")
        num = int(part)
        _require(num <= 0xffffffff, "a684-range")
        vals[name] = num
    return vals, pos


def _validate_n684(v, c, lines):
    _require(v["lwN684ChangeModesTx"] <= 1, "n684-change-modes-range")
    _require(v["lwN684AudOwnerPhone"] <= 1, "n684-aud-owner-range")
    _require(v["lwN684PairFastTry"] <= 1, "n684-pair-try-range")
    _require(v["lwN684PairFastOk"] <= v["lwN684PairFastTry"], "n684-pair-ok-gt-try")
    _require(v["lwN684PairFallback"] <= v["lwN684PairFastTry"], "n684-pair-fb-gt-try")
    _require(v["lwN684PairFastOk"] + v["lwN684PairFallback"] <= 1, "n684-pair-ok-and-fb")
    _require(v["lwN684Flags"] <= 0x0f, "n684-flags-range")
    for bkey in ("SkipDeblock", "WorkerPrioOk", "AudPrioOk", "PairSaved", "PairWrote", "PairWiped", "UnplugExits"):
        _require(c[bkey] <= 1, f"a684-{bkey.lower()}-bool")
    menu_lines = [l for l in lines if l.startswith("lwA683Menu=")]
    _require(len(menu_lines) == 1, "a684-menu-missing")
    menu_opens = int(menu_lines[0][len("lwA683Menu="):].split(",", 1)[0])
    _require(c["TripleTapMenu"] + c["SwipeMenu"] <= menu_opens, "a684-menu-triggers-exceed-opens")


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
        n684, n_pos = _parse_n684_row(lines)
        cfg, c_pos = _parse_cfg_row(lines)
        _validate_n684(n684, cfg, lines)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    norm_lines = []
    for idx, line in enumerate(lines):
        if idx == 0:
            norm_lines.append(report683.HEADER)
            continue
        if idx == n_pos or idx == c_pos:
            continue
        if idx == len(lines) - 2:
            norm_lines.append(report683.FOOTER)
            continue
        norm_lines.append(line)

    base_out = report683.summary(norm_lines, lab_fields, details=True)
    base_parts = base_out.splitlines()
    base_verdict = base_parts[0]
    if base_verdict != report683.VERDICT:
        if base_verdict == report683.BAD_CODE:
            return "\n".join([BAD_CODE] + base_parts[1:]) if details else BAD_CODE
        return base_verdict

    if not details:
        return VERDICT

    out_lines = list(base_parts)
    out_lines[0] = VERDICT
    out_lines.append(
        f"carplay685 gopDrops={n684['lwN684GopDrops']} fkfTx={n684['lwN684ForceKfTx']} "
        f"cmTx={n684['lwN684ChangeModesTx']} audBuf={n684['lwN684AudBufSz']} audOwner={n684['lwN684AudOwnerPhone']} "
        f"pairTry={n684['lwN684PairFastTry']} pairOk={n684['lwN684PairFastOk']} pairFb={n684['lwN684PairFallback']} "
        f"flags=0x{n684['lwN684Flags']:x} skipDeblock={cfg['SkipDeblock']} "
        f"prio={cfg['WorkerPrioOk']}/{cfg['AudPrioOk']} pair={cfg['PairSaved']}/{cfg['PairWrote']}/{cfg['PairWiped']} "
        f"exit={cfg['TripleTapMenu']}/{cfg['SwipeMenu']}/{cfg['UnplugExits']}"
    )
    return "\n".join(out_lines)
