"""Read-only 6.83 full-CarPlay report checker.

Extends report682 (port-7003 TCP stall & feed680 NCM tail diagnostics + single-touch +
visible-exit + hwvid-recover) with:
- two lwN683* aggregate telemetry rows placed between lwN682NcmDropNoNcmh= and lwV680Flags=
- one lwA683Menu= UI/async/waveOut aggregate row placed between lwI681State= and ncmMode=
- optional permanent-mode window (lwN658WindowMs=0 when permanentMode=1, or 120000 in diag mode).
Zero raw payload, zero keys, strict mixed-version isolation.
"""
if __package__:
    from . import report681, report682
else:
    import report681, report682

PREFIX = "CEProbe 6.83 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD"
VERDICT = "SD683_FULL_CARPLAY"
BAD_CODE = "SD683_INCONSISTENT"
FOOTER = "Full CarPlay diagnostics. Phone effect not measured."

_ROW0_KEYS = (
    "lwN683UsbReadSz",
    "lwN683TailRawNcmh",
    "lwN683TailRawNdp",
    "lwN683TailRawV6Eth",
    "lwN683TailFirstOff",
    "lwN683TailZeroBytes",
    "lwN683AudSetup100",
    "lwN683AudSetup101",
    "lwN683AudTeardown",
)

_ROW1_KEYS = (
    "lwN683AudRxPkts",
    "lwN683AudDecOk",
    "lwN683AudDecFail",
    "lwN683AudDropFull",
    "lwN683AudCtrlPkts",
    "lwN683AudLastRate",
    "lwN683AudLastCh",
    "lwN683NightModeTx",
    "lwN683ModeFlags",
)

_MENU_NAMES = (
    "MenuOpens",
    "MenuResumes",
    "AsyncDecOk",
    "AsyncDrops",
    "WaveOpenOk",
    "WaveOpenErr",
    "WaveBufsOut",
    "WaveUnderruns",
    "AudDuckEvents",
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


def _parse_n683_rows(lines):
    r1_idx = [i for i, l in enumerate(lines) if l.startswith("lwN682NcmDropNoNcmh=")]
    v680_idx = [i for i, l in enumerate(lines) if l.startswith("lwV680Flags=")]
    _require(len(r1_idx) == 1 and len(v680_idx) == 1, "n683-anchors")
    start = r1_idx[0] + 1
    end = start + 2
    _require(end == v680_idx[0], "n683-row-placement")

    for i, line in enumerate(lines):
        if start <= i < end:
            continue
        _require(not line.lstrip().startswith("lwN683"), "n683-duplicate-or-stray")

    vals = {}
    vals.update(_parse_kv_row(lines[start], _ROW0_KEYS, "n683-row0"))
    vals.update(_parse_kv_row(lines[start + 1], _ROW1_KEYS, "n683-row1"))
    return vals, start, end


def _parse_menu_row(lines):
    st_idx = [i for i, l in enumerate(lines) if l.startswith("lwI681State=")]
    ncm_idx = [i for i, l in enumerate(lines) if l.startswith("ncmMode=")]
    _require(len(st_idx) == 1 and len(ncm_idx) == 1, "a683-anchors")
    pos = st_idx[0] + 1
    _require(pos + 1 == ncm_idx[0], "a683-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwA683"), "a683-duplicate-or-stray")

    line = lines[pos]
    _require(line.startswith("lwA683Menu="), "a683-prefix")
    raw = line[len("lwA683Menu="):]
    _require(raw and (" " not in raw) and ("\t" not in raw), "a683-format")
    parts = raw.split(",")
    _require(len(parts) == len(_MENU_NAMES), "a683-width")
    vals = {}
    for name, part in zip(_MENU_NAMES, parts):
        _require(part.isascii() and part.isdecimal() and len(part) <= 10, "a683-val")
        num = int(part)
        _require(num <= 0xffffffff, "a683-range")
        vals[name] = num
    return vals, pos


def _validate_n683(v, m):
    _require(v["lwN683UsbReadSz"] in (0, 8192, 16384, 32768), "n683-usb-read-size")
    _require(v["lwN683AudDecOk"] + v["lwN683AudDecFail"] <= v["lwN683AudRxPkts"], "n683-aud-dec-exceeds-rx")
    _require(v["lwN683AudDropFull"] <= v["lwN683AudDecOk"], "n683-aud-drop-exceeds-ok")
    _require(v["lwN683AudLastCh"] in (0, 1, 2), "n683-aud-ch-range")
    _require(v["lwN683ModeFlags"] <= 0x0f, "n683-mode-flags-range")
    _require(m["MenuResumes"] <= m["MenuOpens"], "a683-resume-exceeds-open")
    _require(m["WaveOpenOk"] <= 1, "a683-wave-open-bool")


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
        n683, n_start, n_end = _parse_n683_rows(lines)
        menu, m_pos = _parse_menu_row(lines)
        _validate_n683(n683, menu)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    # Check lwN658WindowMs: allow 0 (permanent mode) or 120000 (120 s diagnostic mode).
    win_ms = None
    norm_lines = []
    for idx, line in enumerate(lines):
        if idx == 0:
            norm_lines.append(report682.HEADER)
            continue
        if (n_start <= idx < n_end) or idx == m_pos:
            continue
        if idx == len(lines) - 2:
            norm_lines.append(report682.FOOTER)
            continue
        if "lwN658WindowMs=" in line:
            toks = line.split()
            new_toks = []
            for tok in toks:
                if tok.startswith("lwN658WindowMs="):
                    val_s = tok.split("=", 1)[1]
                    if not (val_s.isascii() and val_s.isdecimal()):
                        return BAD_CODE + ("\nreason=n683-window-val" if details else "")
                    win_ms = int(val_s)
                    if win_ms not in (0, 120000):
                        return BAD_CODE + ("\nreason=n683-window-range" if details else "")
                    new_toks.append("lwN658WindowMs=120000")
                else:
                    new_toks.append(tok)
            norm_lines.append(" ".join(new_toks))
        else:
            norm_lines.append(line)

    base_out = report682.summary(norm_lines, lab_fields, details=True)
    base_parts = base_out.splitlines()
    base_verdict = base_parts[0]
    if base_verdict != report682.VERDICT:
        if base_verdict == report682.BAD_CODE:
            return "\n".join([BAD_CODE] + base_parts[1:]) if details else BAD_CODE
        return base_verdict

    if not details:
        return VERDICT

    mf = n683["lwN683ModeFlags"]
    out_lines = list(base_parts)
    out_lines[0] = VERDICT
    out_lines.append(
        f"carplay683 perm={mf & 1} audEn={(mf >> 1) & 1} night={(mf >> 2) & 1} asyncDec={(mf >> 3) & 1} "
        f"winMs={win_ms} usbRead={n683['lwN683UsbReadSz']} nightTx={n683['lwN683NightModeTx']} "
        f"menu={menu['MenuOpens']}/{menu['MenuResumes']} async={menu['AsyncDecOk']}/drop={menu['AsyncDrops']}"
    )
    out_lines.append(
        f"audio683 setup100/101/td={n683['lwN683AudSetup100']}/{n683['lwN683AudSetup101']}/{n683['lwN683AudTeardown']} "
        f"rx/ok/fail/drop={n683['lwN683AudRxPkts']}/{n683['lwN683AudDecOk']}/{n683['lwN683AudDecFail']}/{n683['lwN683AudDropFull']} "
        f"ctrl={n683['lwN683AudCtrlPkts']} fmt={n683['lwN683AudLastRate']}x{n683['lwN683AudLastCh']} "
        f"wave={menu['WaveOpenOk']}/err={menu['WaveOpenErr']}/bufs={menu['WaveBufsOut']}/ur={menu['WaveUnderruns']}/duck={menu['AudDuckEvents']}"
    )
    out_lines.append(
        f"tail683 raw(ncmh/ndp/v6)={n683['lwN683TailRawNcmh']}/{n683['lwN683TailRawNdp']}/{n683['lwN683TailRawV6Eth']} "
        f"firstOff={n683['lwN683TailFirstOff']} zeroBytes={n683['lwN683TailZeroBytes']}"
    )
    return "\n".join(out_lines)
