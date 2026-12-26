"""Read-only 6.88 full-CarPlay report checker.

Extends report687 with:
- one lwN688* aggregate telemetry row between lwN687InfoResMode= and lwV680Flags=
- one lwA688Cfg= audio/persistence/direct-cfg6 config row between lwA687Cfg= and ncmMode=
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report686, report687
else:
    import report686, report687

PREFIX = "CEProbe 6.88 / "
HEADER = PREFIX + "05AC:12A8 / scalar-v5 + audio-fix + usb-replug + cfg-store / SD"
VERDICT = "SD688_FULL_CARPLAY"
BAD_CODE = "SD688_INCONSISTENT"
FOOTER = "Full CarPlay diagnostics. Phone effect not measured."

_ROW0_KEYS = (
    "lwN688InfoAudioProfile",
    "lwN688Setup1Flags",
    "lwN688KaRx",
    "lwN688FocusTx",
    "lwN688NtpSyncOk",
    "lwN688DirectCfg6",
    "lwN688UsbDetachNotify",
    "lwN688BpDrips",
    "lwN688AudSetup100Rate",
    "lwN688AudSetup101Rate",
)

_CFG_NAMES = (
    "AudioProfile",
    "WaveOutRate",
    "BeepCount",
    "BeepLastErr",
    "CfgLoaded",
    "CfgSaved",
    "DirectCfg6",
)


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _parse_n688_row(lines):
    r7_idx = [i for i, l in enumerate(lines) if l.startswith("lwN687InfoResMode=")]
    v680_idx = [i for i, l in enumerate(lines) if l.startswith("lwV680Flags=")]
    _require(len(r7_idx) == 1 and len(v680_idx) == 1, "n688-anchors")
    pos = r7_idx[0] + 1
    _require(pos + 1 == v680_idx[0], "n688-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwN688"), "n688-duplicate-or-stray")

    return report686._parse_kv_row(lines[pos], _ROW0_KEYS, "n688-row0"), pos


def _parse_cfg_row(lines):
    a7_idx = [i for i, l in enumerate(lines) if l.startswith("lwA687Cfg=")]
    ncm_idx = [i for i, l in enumerate(lines) if l.startswith("ncmMode=")]
    _require(len(a7_idx) == 1 and len(ncm_idx) == 1, "a688-anchors")
    pos = a7_idx[0] + 1
    _require(pos + 1 == ncm_idx[0], "a688-row-placement")

    for i, line in enumerate(lines):
        if i == pos:
            continue
        _require(not line.lstrip().startswith("lwA688"), "a688-duplicate-or-stray")

    line = lines[pos]
    _require(line.startswith("lwA688Cfg="), "a688-prefix")
    raw = line[len("lwA688Cfg="):]
    _require(raw and (" " not in raw) and ("\t" not in raw), "a688-format")
    parts = raw.split(",")
    _require(len(parts) == len(_CFG_NAMES), "a688-width")
    vals = {}
    for name, part in zip(_CFG_NAMES, parts):
        _require(part.isascii() and part.isdecimal() and len(part) <= 10, "a688-val")
        num = int(part)
        _require(num <= 0xffffffff, "a688-range")
        vals[name] = num
    return vals, pos


def _validate_n688(v, c):
    _require(v["lwN688InfoAudioProfile"] <= 1, "n688-info-aud-prof-range")
    _require(v["lwN688Setup1Flags"] <= 0x7f, "n688-setup1-flags-range")
    _require(v["lwN688DirectCfg6"] <= 1, "n688-direct-cfg6-bool")
    _require(v["lwN688AudSetup100Rate"] <= 48000, "n688-aud100-rate-range")
    _require(v["lwN688AudSetup101Rate"] <= 48000, "n688-aud101-rate-range")
    _require(c["AudioProfile"] <= 1, "a688-aud-prof-range")
    _require(c["WaveOutRate"] in (0, 44100, 48000), "a688-wave-rate")
    _require(c["CfgLoaded"] <= 1 and c["CfgSaved"] <= 1, "a688-cfg-bool")
    _require(c["DirectCfg6"] <= 1, "a688-direct-cfg6-bool")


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
        n688, n8_pos = _parse_n688_row(lines)
        cfg8, c8_pos = _parse_cfg_row(lines)
        _validate_n688(n688, cfg8)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    norm_lines = []
    for idx, line in enumerate(lines):
        if idx == 0:
            norm_lines.append(report687.HEADER)
            continue
        if idx == n8_pos or idx == c8_pos:
            continue
        norm_lines.append(line)

    res = report687.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report687.VERDICT:
        if not details:
            return VERDICT
        detail688 = (
            f"carplay688 audProf={cfg8['AudioProfile']} infoProf={n688['lwN688InfoAudioProfile']} "
            f"waveRate={cfg8['WaveOutRate']} beep={cfg8['BeepCount']}/err={cfg8['BeepLastErr']} "
            f"cfg={cfg8['CfgLoaded']}/{cfg8['CfgSaved']} s1Flags=0x{n688['lwN688Setup1Flags']:x} "
            f"kaRx={n688['lwN688KaRx']} focusTx={n688['lwN688FocusTx']} ntpSync={n688['lwN688NtpSyncOk']} "
            f"direct6={n688['lwN688DirectCfg6']}/{cfg8['DirectCfg6']} detach={n688['lwN688UsbDetachNotify']} "
            f"drips={n688['lwN688BpDrips']} audRate={n688['lwN688AudSetup100Rate']}/{n688['lwN688AudSetup101Rate']}"
        )
        return VERDICT + res[len(report687.VERDICT):] + "\n" + detail688
    if head == report687.BAD_CODE:
        return BAD_CODE + res[len(report687.BAD_CODE):]
    return res
