"""Read-only 6.87 full-CarPlay report checker.

Extends report686/report683 with:
- one lwN687* aggregate telemetry row between lwN684GopDrops= and lwV680Flags=
- one lwA687Cfg= UI resolution/backpressure config row between lwA684Cfg= and ncmMode=
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report683, report686
else:
    import report683, report686

PREFIX = "CEProbe 6.87 / "
HEADER = PREFIX + "05AC:12A8 / res-select + tcp-bp + audio-diag + usb-accept / SD"
VERDICT = "SD687_FULL_CARPLAY"
BAD_CODE = "SD687_INCONSISTENT"
FOOTER = "Full CarPlay diagnostics. Phone effect not measured."

_ROW0_KEYS = (
    "lwN687InfoResMode",
    "lwN687BpPauses",
    "lwN687BpMaxHoldMs",
    "lwN687BpTimeouts",
    "lwN687SetupStreamMask",
    "lwN687AudSetupSeen",
    "lwN687AudSetupRejMask",
    "lwN687AudFmtSeen",
    "lwN687ModesAudEnt",
    "lwN687UsbAcceptFlags",
)

_CFG_NAMES = (
    "VideoResMode",
    "TcpBpEnabled",
)


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _parse_n687_row(lines):
    r1_idx = [i for i, l in enumerate(lines) if l.startswith("lwN684GopDrops=")]
    v680_idx = [i for i, l in enumerate(lines) if l.startswith("lwV680Flags=")]
    _require(len(r1_idx) == 1 and len(v680_idx) == 1, "n687-anchors")
    pos = r1_idx[0] + 1
    _require(pos + 1 == v680_idx[0], "n687-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwN687"), "n687-duplicate-or-stray")

    return report686._parse_kv_row(lines[pos], _ROW0_KEYS, "n687-row0"), pos


def _parse_cfg_row(lines):
    m_idx = [i for i, l in enumerate(lines) if l.startswith("lwA684Cfg=")]
    ncm_idx = [i for i, l in enumerate(lines) if l.startswith("ncmMode=")]
    _require(len(m_idx) == 1 and len(ncm_idx) == 1, "a687-anchors")
    pos = m_idx[0] + 1
    _require(pos + 1 == ncm_idx[0], "a687-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwA687"), "a687-duplicate-or-stray")

    line = lines[pos]
    _require(line.startswith("lwA687Cfg="), "a687-prefix")
    raw = line[len("lwA687Cfg="):]
    _require(raw and (" " not in raw) and ("\t" not in raw), "a687-format")
    parts = raw.split(",")
    _require(len(parts) == len(_CFG_NAMES), "a687-width")
    vals = {}
    for name, part in zip(_CFG_NAMES, parts):
        _require(part.isascii() and part.isdecimal() and len(part) <= 10, "a687-val")
        num = int(part)
        _require(num <= 0xffffffff, "a687-range")
        vals[name] = num
    return vals, pos


def _validate_n687(v, c, n684):
    _require(v["lwN687InfoResMode"] <= 3, "n687-info-res-mode-range")
    _require(v["lwN687BpTimeouts"] <= v["lwN687BpPauses"], "n687-bp-timeouts-gt-pauses")
    _require(v["lwN687SetupStreamMask"] <= 0x3f, "n687-setup-mask-range")
    _require(v["lwN687AudSetupRejMask"] <= 0x7f, "n687-aud-rej-range")
    _require(v["lwN687UsbAcceptFlags"] <= 0xff, "n687-usb-accept-range")
    _require(c["VideoResMode"] <= 2, "a687-video-res-range")
    _require(c["TcpBpEnabled"] <= 1, "a687-tcp-bp-bool")
    _require(n684["lwN684ChangeModesTx"] == 0, "n687-change-modes-forbidden")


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
        n687, n7_pos = _parse_n687_row(lines)
        cfg7, c7_pos = _parse_cfg_row(lines)
        n684_idx = [i for i, l in enumerate(lines) if l.startswith("lwN684GopDrops=")]
        _require(len(n684_idx) == 1, "n684-missing")
        n684 = report686._parse_kv_row(lines[n684_idx[0]], report686._ROW0_KEYS, "n684-row0")
        _validate_n687(n687, cfg7, n684)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    norm_lines = []
    for idx, line in enumerate(lines):
        if idx == 0:
            norm_lines.append(report686.HEADER)
            continue
        if idx == n7_pos or idx == c7_pos:
            continue
        norm_lines.append(line)

    res = report686.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report686.VERDICT:
        if not details:
            return VERDICT
        pk = n687["lwN687ModesAudEnt"]
        ent_first = pk & 0xf
        ent_last = (pk >> 4) & 0xf
        ent_flips = (pk >> 8) & 0xff
        ent_c1 = (pk >> 16) & 0xff
        ent_c2 = (pk >> 24) & 0xff
        detail687 = (
            f"carplay687 resMode={cfg7['VideoResMode']} infoRes={n687['lwN687InfoResMode']} "
            f"bpEn={cfg7['TcpBpEnabled']} bp={n687['lwN687BpPauses']}/to={n687['lwN687BpTimeouts']}/maxMs={n687['lwN687BpMaxHoldMs']} "
            f"setupMask=0x{n687['lwN687SetupStreamMask']:x} audSeen={n687['lwN687AudSetupSeen']} "
            f"audRej=0x{n687['lwN687AudSetupRejMask']:x} audFmt=0x{n687['lwN687AudFmtSeen']:x} "
            f"audEnt={ent_first}->{ent_last}({ent_flips},{ent_c1},{ent_c2}) "
            f"usbAcc=0x{n687['lwN687UsbAcceptFlags']:x}"
        )
        return VERDICT + res[len(report686.VERDICT):] + "\n" + detail687
    if head == report686.BAD_CODE:
        return BAD_CODE + res[len(report686.BAD_CODE):]
    return res
