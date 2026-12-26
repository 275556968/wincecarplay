"""Read-only 6.93 full-CarPlay report checker.

Accepts the 6.93 header (same telemetry schema as 6.88–6.92, adding 400x240
ultra-fast resolution tier VideoResMode=3 / lwN687InfoResMode=4, restored
SW-mode CVR_WaitComplete, periodic forceKeyFrame + decErr->need_idr, fixed
waveOut buffer pool with 64-85 ms pre-buffer, 0x8001 single-core yield, and
configurable 0-second auto-start).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report688
else:
    import report688

PREFIX = "CEProbe 6.93 / "
HEADER = PREFIX + "05AC:12A8 / cvrwait-fix + periodic-idr + aud-pool + 400x240 + autostart0 / SD"
VERDICT = "SD693_FULL_CARPLAY"
BAD_CODE = "SD693_INCONSISTENT"
FOOTER = report688.FOOTER


def _kv_int(line, key):
    for tok in line.split():
        k, sep, v = tok.partition("=")
        if sep and k == key:
            try:
                return int(v)
            except ValueError:
                return None
    return None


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

    orig_info_res = None
    orig_res_mode = None
    norm_lines = [report688.HEADER]
    for line in lines[1:]:
        if line.startswith("lwN687InfoResMode="):
            iv = _kv_int(line, "lwN687InfoResMode")
            if iv is not None:
                if iv < 0 or iv > 4:
                    return BAD_CODE + ("\nreason=n687-info-res-mode-range" if details else "")
                if iv == 4:
                    orig_info_res = 4
                    line = line.replace("lwN687InfoResMode=4", "lwN687InfoResMode=3", 1)
        elif line.startswith("lwA687Cfg="):
            raw = line[len("lwA687Cfg="):]
            parts = raw.split(",")
            if len(parts) == 2 and parts[0].isascii() and parts[0].isdecimal():
                rv = int(parts[0])
                if rv < 0 or rv > 3:
                    return BAD_CODE + ("\nreason=a687-video-res-range" if details else "")
                if rv == 3:
                    orig_res_mode = 3
                    line = f"lwA687Cfg=2,{parts[1]}"
        norm_lines.append(line)

    res = report688.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report688.VERDICT:
        tail = res[len(report688.VERDICT):] if details else ""
        if details and orig_res_mode == 3:
            tail = tail.replace("resMode=2", "resMode=3", 1)
        if details and orig_info_res == 4:
            tail = tail.replace("infoRes=3", "infoRes=4", 1)
        return VERDICT + tail
    if head == report688.BAD_CODE:
        return BAD_CODE + res[len(report688.BAD_CODE):]
    return res
