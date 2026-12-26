"""Read-only 6.81 single-touch + visible-exit + lossless compact-trace report checker.

Distinguishes five failure boundaries (no video / no window input / local or outside only /
not ready or blocked / written without post-frame update / written with post-frame shown).
Never treats tcp_write/tcp_output success as phone confirmation.
"""
import re

if __package__:
    from . import link666, link668, report676
else:
    import link666, link668, report676

PREFIX = "CEProbe 6.81 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 single-touch + visible-exit + hwvid-recover + 120s / SD"
VERDICT = "SD681_SINGLE_TOUCH_120S"
BAD_CODE = "SD681_INCONSISTENT"
FOOTER = "Single-touch diagnostics. Phone effect not measured."

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/"
_CHAR_VAL = {ch: idx for idx, ch in enumerate(ALPHABET)}

_I681_ROWS = (
    ("lwI681Ui", ("WinDown", "WinMove", "WinUp", "Down", "Move", "Up", "Cancel", "Outside")),
    ("lwI681Local", ("Ask", "Back", "Confirm", "Hidden", "Stale", "Lost", "NotReady", "Full")),
    ("lwI681In", ("EnDown", "EnMove", "EnUp", "EnCancel", "Merged", "MoveDrop", "Peak", "HeldStop")),
    ("lwI681Pipe", ("ReadyCount", "Resets", "Taken", "Discard", "BadSeq", "WriteErr", "Busy", "OutErr")),
    ("lwI681Tx", ("TxDown", "TxMove", "TxUp", "TxCancel", "HeldWire", "ResetDown", "QueueMax", "OutputOk")),
    ("lwI681Ms", ("FrameAt", "InputAt", "WriteAt", "GotAt", "ShownAt", "CloseAt", "ReadyAt", "LastRenderAt")),
    ("lwI681Flow", ("BeforeBytes", "AfterBytes", "BeforeFrames", "AfterFrames", "BeforeRender", "AfterRender", "FrameWait", "MaxRxGap")),
    ("lwI681Cost", ("DecN", "DecSum", "RenN", "RenSum", "PollMax", "UiGap", "LagMax", "IdleMax")),
    ("lwI681State", ("RectErr", "BarPaint", "Capture", "Cancelled", "OldEpoch", "Expired", "PutErr", "UiClosed")),
)
_I681_PREFIXES = tuple(name + "=" for name, _ in _I681_ROWS)
_COMPACT_PREFIXES = ("T681=", "A681=", "N681=")
_STRAY_681_PREFIXES = ("lwI681", "T681=", "A681=", "N681=", "localUsbCount=")

_STOP_RE = re.compile(
    r"stopSource=([A-Za-z0-9_]+) stopMs=([0-9]{1,10}) slot=([0-9]{1,10}) "
    r"stopStep=([0-9]{1,10}) firstStop=([01]) secondStop=([01])"
)
_FINISH_RE = re.compile(r"Finish=([A-Za-z0-9_]+) armed=([01]) elapsedMs=([0-9]{1,10})")
_USB_COUNT_RE = re.compile(r"localUsbCount=([0-9]{1,10})")
_N68_LINE_RE = re.compile(r"N68 at=([0-9]{1,10}) state=([0-9]{1,10}) queued=([0-9]{1,10})")
_T668_HEAD_RE = re.compile(
    r"trace668Starts=([0-9]{1,3}) trace668Lost=([0-9]{1,10}) "
    r"trace668LastCtrlAt=([0-9]{1,10}) trace668Nd=([0-9]{1,3}) "
    r"trace668NdLost=([0-9]{1,10})"
)

_V680_F_FB_MODE = 1 << 5
_V680_F_SW_MODE = 1 << 8
_V680_F_RENDERED = 1 << 3


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _dec_digits(text, start, count, max_val, label):
    _require(start + count <= len(text), f"{label}-truncated")
    val = 0
    for ch in text[start:start + count]:
        d = _CHAR_VAL.get(ch)
        _require(d is not None, f"{label}-bad-char")
        val = (val << 6) | d
    _require(val <= max_val, f"{label}-overflow")
    return val


def expand_compact_traces(lines):
    """Expand lossless T681=/A681=/N681= rows back to exact P66/S66/A68/N68 lines."""
    has_compact = any(l.lstrip().startswith(_COMPACT_PREFIXES) for l in lines)
    has_plain = any(l.lstrip().startswith(("P66 ", "S66 ", "A68 ", "N68 ")) for l in lines)
    _require(not (has_compact and has_plain), "compact-mixed-with-plain")
    if not has_compact:
        return list(lines), False

    t666_idx = [i for i, l in enumerate(lines) if l.startswith("trace666Polls=")]
    t668_idx = [i for i, l in enumerate(lines) if l.startswith("trace668Starts=")]
    tnd_idx = [i for i, l in enumerate(lines) if l.startswith("lwTNDState=")]
    _require(len(t666_idx) == 1 and len(t668_idx) == 1 and len(tnd_idx) == 1, "compact-anchors")
    _require(t666_idx[0] < t668_idx[0] < tnd_idx[0], "compact-anchor-order")

    t681_idx = [i for i, l in enumerate(lines) if l.lstrip().startswith("T681=")]
    _require(len(t681_idx) == 1 and lines[t681_idx[0]].startswith("T681="), "compact-t681-count")
    _require(t666_idx[0] < t681_idx[0] < t668_idx[0], "compact-t681-pos")

    a681_idx = [i for i, l in enumerate(lines) if l.lstrip().startswith("A681=")]
    n681_idx = [i for i, l in enumerate(lines) if l.lstrip().startswith("N681=")]
    for i in a681_idx:
        _require(lines[i].startswith("A681=") and t668_idx[0] < i < tnd_idx[0], "compact-a681-pos")
    for i in n681_idx:
        _require(lines[i].startswith("N681=") and t668_idx[0] < i < tnd_idx[0], "compact-n681-pos")
    if a681_idx and n681_idx:
        _require(max(a681_idx) < min(n681_idx), "compact-a-after-n")

    n_a_fields = len(link668.A_FIELDS)
    n_n_fields = len(link668.N_FIELDS)
    expanded = []
    for i, line in enumerate(lines):
        if i == t681_idx[0]:
            body = line[5:]
            pos = 0
            while pos < len(body):
                op = body[pos]
                pos += 1
                if op == "P":
                    poll_at = _dec_digits(body, pos, 6, 0xffffffff, "compact-p-at")
                    pos += 6
                    poll_meta = _dec_digits(body, pos, 6, 0xffffffff, "compact-p-meta")
                    pos += 6
                    expanded.append(f"P66 {poll_at} {poll_meta & 65535} {poll_meta >> 16}")
                elif op == "S":
                    send_at = _dec_digits(body, pos, 6, 0xffffffff, "compact-s-at")
                    pos += 6
                    send_meta = _dec_digits(body, pos, 2, 255, "compact-s-meta")
                    pos += 2
                    expanded.append(f"S66 {send_at} {(send_meta >> 5) & 7} {send_meta & 31}")
                else:
                    raise ValueError("compact-t681-op")
        elif line.startswith("A681="):
            body = line[5:]
            _require(len(body) == n_a_fields * 6, "compact-a681-len")
            vals = [_dec_digits(body, k * 6, 6, 0xffffffff, "compact-a681") for k in range(n_a_fields)]
            expanded.append("A68 " + " ".join(f"{k}={v}" for k, v in zip(link668.A_FIELDS, vals)))
        elif line.startswith("N681="):
            body = line[5:]
            _require(len(body) == n_n_fields * 6, "compact-n681-len")
            vals = [_dec_digits(body, k * 6, 6, 0xffffffff, "compact-n681") for k in range(n_n_fields)]
            expanded.append("N68 " + " ".join(f"{k}={v}" for k, v in zip(link668.N_FIELDS, vals)))
        else:
            expanded.append(line)
    return expanded, True


def _parse_i681_rows(lines):
    v680_w = [i for i, l in enumerate(lines) if l.startswith("lwV680Width=")]
    ncm_i = [i for i, l in enumerate(lines) if l.startswith("ncmMode=")]
    _require(len(v680_w) == 1 and len(ncm_i) == 1, "i681-anchors")
    start = v680_w[0] + 1
    end = start + len(_I681_ROWS)
    _require(end == ncm_i[0], "i681-row-placement")

    for i, line in enumerate(lines):
        if start <= i < end:
            continue
        _require(not line.lstrip().startswith("lwI681"), "i681-duplicate-or-stray")

    vals = {}
    for offset, (prefix, names) in enumerate(_I681_ROWS):
        line = lines[start + offset]
        _require(line.startswith(prefix + "="), "i681-row-prefix")
        raw = line[len(prefix) + 1:]
        _require(raw and (" " not in raw) and ("\t" not in raw), "i681-row-format")
        parts = raw.split(",")
        _require(len(parts) == len(names) == 8, "i681-row-width")
        for name, part in zip(names, parts):
            _require(part.isascii() and part.isdecimal() and len(part) <= 10, "i681-value")
            num = int(part)
            _require(num <= 0xffffffff, "i681-value-range")
            vals[name] = num
    return vals, start, end


def _extract_kv(lines, prefixes):
    out = {}
    for line in lines:
        if any(line.startswith(p) for p in prefixes):
            for tok in line.split():
                k, eq, v = tok.partition("=")
                if eq and v.isascii() and v.isdecimal():
                    out[k] = int(v)
    return out


def _validate_n68(lines):
    heads = [l for l in lines if l.startswith("trace668Starts=")]
    _require(len(heads) == 1, "t668-head-count")
    m = _T668_HEAD_RE.fullmatch(heads[0])
    _require(m is not None, "t668-head-shape")
    nd_count = int(m.group(4))
    _require(nd_count <= link668.MAX_ND, "n68-count-bound")
    n68_lines = [l for l in lines if l.lstrip().startswith("N68 ")]
    _require(len(n68_lines) == nd_count, "n68-row-count")
    prev_at = 0
    for line in n68_lines:
        nm = _N68_LINE_RE.fullmatch(line)
        _require(nm is not None, "n68-row-shape")
        at, state, queued = int(nm.group(1)), int(nm.group(2)), int(nm.group(3))
        _require(prev_at <= at <= 0xffffffff and state <= 6 and queued <= 1, "n68-row-range")
        prev_at = at


def _validate_i681(v, x):
    _require(v["HeldStop"] <= 1 and v["HeldWire"] <= 1 and v["UiClosed"] <= 1, "i681-bool-range")
    _require(v["Peak"] <= 64, "i681-peak-exceeds-cap")

    _require(v["Down"] <= v["WinDown"] and v["Move"] <= v["WinMove"] and v["Up"] <= v["WinUp"],
             "i681-video-exceeds-win")
    _require(v["Down"] + v["Outside"] <= v["WinDown"], "i681-down-outside-exceeds-windown")
    _require(v["Ask"] + v["Back"] + v["Confirm"] <= v["WinUp"], "i681-local-exceeds-winup")
    _require(v["Confirm"] <= v["Ask"], "i681-confirm-exceeds-ask")

    _require(v["EnDown"] <= v["Down"], "i681-endown-exceeds-down")
    _require(v["EnMove"] + v["Merged"] + v["MoveDrop"] <= v["Move"], "i681-enmove-exceeds-move")
    _require(v["EnUp"] <= v["Up"], "i681-enup-exceeds-up")
    _require(v["EnCancel"] <= v["Cancel"], "i681-encancel-exceeds-cancel")

    enq = v["EnDown"] + v["EnMove"] + v["EnUp"] + v["EnCancel"]
    _require(v["Taken"] <= enq, "i681-taken-exceeds-enq")
    _require(v["TxDown"] <= v["EnDown"] and v["TxMove"] <= v["EnMove"] and v["TxUp"] <= v["EnUp"],
             "i681-tx-exceeds-enq")
    tx_total = v["TxDown"] + v["TxMove"] + v["TxUp"] + v["TxCancel"]
    _require(v["OutputOk"] + v["OutErr"] == tx_total, "i681-output-mismatch-tx")
    _require(v["OldEpoch"] + v["Expired"] + v["BadSeq"] <= v["Discard"] <= v["Taken"],
             "i681-discard-bounds")

    v_ring = x["lwV680RingOk"]
    v_dec = x["lwV680DecOk"]
    v_ren = x["lwV680RenOk"]
    v_max_dec = x["lwV680MaxDecMs"]
    v_max_ren = x["lwV680MaxRenMs"]
    rx_bytes = x["lwS674RxBytes"]
    vcand = x["lwS674VideoCandMsgs"]

    _require((v["FrameAt"] > 0) == (v_ren > 0) == (v["LastRenderAt"] > 0), "i681-frame-at-presence")
    _require((v["InputAt"] > 0) == (v["Down"] > 0), "i681-input-at-presence")
    _require((v["WriteAt"] > 0) == (tx_total > 0), "i681-write-at-presence")
    _require((v["ReadyAt"] > 0) == (v["ReadyCount"] > 0), "i681-ready-at-presence")
    _require((v["GotAt"] > 0) == (v["AfterFrames"] > 0), "i681-got-at-presence")
    _require((v["ShownAt"] > 0) == (v["AfterRender"] > 0), "i681-shown-at-presence")
    _require((v["CloseAt"] > 0) == (v["UiClosed"] == 1), "i681-close-at-presence")

    if v["WriteAt"] == 0:
        _require(
            v["AfterBytes"] == 0 and v["AfterFrames"] == 0 and v["AfterRender"] == 0 and
            v["GotAt"] == 0 and v["ShownAt"] == 0,
            "i681-post-write-nonzero-without-write",
        )
    else:
        _require(
            v["InputAt"] > 0 and v["ReadyAt"] > 0 and
            v["InputAt"] <= v["WriteAt"] and v["ReadyAt"] <= v["WriteAt"],
            "i681-write-time-order",
        )
    if v["FrameAt"] > 0:
        _require(v["FrameAt"] <= v["LastRenderAt"], "i681-frame-last-order")
    if v["InputAt"] > 0:
        _require(v["FrameAt"] > 0 and v["FrameAt"] <= v["InputAt"], "i681-frame-input-order")
    if v["GotAt"] > 0:
        _require(v["WriteAt"] <= v["GotAt"], "i681-write-got-order")
    if v["ShownAt"] > 0:
        _require(v["WriteAt"] <= v["ShownAt"] and v["FrameAt"] <= v["ShownAt"] <= v["LastRenderAt"],
                 "i681-shown-time-order")
    if v["CloseAt"] > 0:
        for key in ("ReadyAt", "FrameAt", "InputAt", "WriteAt", "GotAt", "ShownAt", "LastRenderAt"):
            if v[key] > 0:
                _require(v[key] <= v["CloseAt"], f"i681-close-before-{key}")

    _require(v["BeforeRender"] + v["AfterRender"] == v_ren, "i681-render-split-mismatch")
    if v_ring == 1:
        _require(v["BeforeBytes"] + v["AfterBytes"] == rx_bytes, "i681-bytes-split-mismatch")
        _require(v["BeforeFrames"] + v["AfterFrames"] == vcand, "i681-frames-split-mismatch")
    else:
        _require(
            v["BeforeBytes"] == 0 and v["AfterBytes"] == 0 and
            v["BeforeFrames"] == 0 and v["AfterFrames"] == 0,
            "i681-flow-nonzero-without-ring",
        )

    if v_dec > 0:
        _require(v["DecN"] > 0, "i681-dec-n-zero")
    if v["DecN"] == 0:
        _require(v["DecSum"] == 0, "i681-dec-sum-nonzero")
    elif v_max_dec > 0:
        _require(v["DecSum"] >= v_max_dec, "i681-dec-sum-below-max")

    _require(v["RenN"] >= v_ren, "i681-ren-n-below-renok")
    if v["RenN"] == 0:
        _require(v["RenSum"] == 0, "i681-ren-sum-nonzero")
    elif v_max_ren > 0:
        _require(v["RenSum"] >= v_max_ren, "i681-ren-sum-below-max")
    return tx_total


def _fmt_ms(val):
    return str(val) if val > 0 else "NA"


def _fmt_avg(total, count):
    return f"{total // count}" if count > 0 else "NA"


def _video_path(flags, ren_ok):
    if flags & _V680_F_SW_MODE:
        return "SW_EDGE264_CVR"
    if flags & _V680_F_FB_MODE:
        return "HW_FB_CVR"
    if ren_ok > 0 or (flags & _V680_F_RENDERED):
        return "HW_BSM_CVR"
    return "NONE"


def _touch_stage(v, ren_ok, tx_total):
    if ren_ok == 0:
        return "NO_VIDEO"
    if v["WinDown"] == 0 and v["WinMove"] == 0 and v["WinUp"] == 0:
        return "NO_WINDOW_INPUT"
    if v["Down"] == 0:
        return "LOCAL_OR_OUTSIDE_ONLY"
    if tx_total == 0:
        return "NOT_READY_OR_BLOCKED"
    if v["AfterRender"] == 0:
        return "WRITTEN_NO_POST_FRAME"
    return "WRITTEN_POST_FRAME_SHOWN"


def summary(lines, lab_fields, *, details=False):
    if not lines:
        return "WRONG_VERSION"
    if lines[0] != HEADER:
        return "MIXED_REPORT" if lines[0].startswith(PREFIX) else "WRONG_VERSION"
    if any(line.lstrip().startswith("CEProbe ") for line in lines[1:]) or any(
            line.lstrip().startswith("lwN682") for line in lines) or any(
            token.partition("=")[0] in lab_fields for line in lines for token in line.split() if "=" in token):
        return "MIXED_REPORT"
    if lines[-1] != "[END]" or sum(line.strip() == "[END]" for line in lines) != 1:
        return "INCOMPLETE"
    if len(lines) < 3 or lines[-2] != FOOTER:
        return BAD_CODE + ("\nreason=footer-mismatch" if details else "")

    try:
        expanded, is_compact = expand_compact_traces(lines)
        fin_idx = [i for i, l in enumerate(expanded) if l.startswith("Finish=")]
        _require(len(fin_idx) == 1, "finish-line-count")
        fin_m = _FINISH_RE.fullmatch(expanded[fin_idx[0]])
        _require(fin_m is not None, "finish-line-shape")
        fin_reason, fin_elapsed = fin_m.group(1), int(fin_m.group(3))
        _require(fin_elapsed <= 0xffffffff, "finish-elapsed-range")

        usb_idx = [i for i, l in enumerate(expanded) if l.lstrip().startswith("localUsbCount=")]
        _require(len(usb_idx) == 1 and expanded[usb_idx[0]].startswith("localUsbCount="), "local-usb-count-row")
        _require(usb_idx[0] < fin_idx[0], "local-usb-count-pos")
        usb_m = _USB_COUNT_RE.fullmatch(expanded[usb_idx[0]])
        _require(usb_m is not None and int(usb_m.group(1)) <= 0xffffffff, "local-usb-count-value")

        stop_lines = [l for l in expanded if l.startswith("stopSource=")]
        _require(len(stop_lines) == 1, "stop-source-count")
        stop_m = _STOP_RE.fullmatch(stop_lines[0])
        _require(stop_m is not None, "stop-source-shape")
        stop_src, stop_ms = stop_m.group(1), int(stop_m.group(2))
        _require(stop_ms <= 0xffffffff and int(stop_m.group(3)) <= 0xffffffff and int(stop_m.group(4)) <= 0xffffffff,
                 "stop-source-range")

        _validate_n68(expanded)
        i681, i_start, i_end = _parse_i681_rows(expanded)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    base_lines = [report676.HEADER680] + [
        line for idx, line in enumerate(expanded)
        if idx != 0 and idx != usb_idx[0] and not (i_start <= idx < i_end)
    ]
    base_out = report676.summary(base_lines, lab_fields, details=True)
    base_parts = base_out.splitlines()
    base_verdict = base_parts[0]
    if base_verdict != report676.VERDICT680:
        if base_verdict == "SD680_INCONSISTENT":
            return "\n".join([BAD_CODE] + base_parts[1:]) if details else BAD_CODE
        return base_verdict

    cross = _extract_kv(expanded, ("lwV680Flags=", "lwV680Width=", "lwS674RxBytes=", "lwS674KeepaliveMsgs="))
    try:
        tx_total = _validate_i681(i681, cross)
    except ValueError as exc:
        return BAD_CODE + ("\nreason=" + str(exc) if details else "")

    if not details:
        return VERDICT

    v_flags = cross["lwV680Flags"]
    v_ren = cross["lwV680RenOk"]
    v_max_dec = cross["lwV680MaxDecMs"]
    v_max_ren = cross["lwV680MaxRenMs"]
    rendered = 1 if (v_flags & _V680_F_RENDERED) or v_ren > 0 else 0
    confirm_stop = "YES" if (stop_src == "button" and i681["Confirm"] > 0) else "NO"

    out_lines = list(base_parts)
    out_lines[0] = VERDICT
    out_lines.append(
        f"stop681 stopSource={stop_src} stopMs={stop_ms} finish={fin_reason} elapsedMs={fin_elapsed} "
        f"exitAsk={i681['Ask']} exitCancel={i681['Back']} exitConfirm={i681['Confirm']} "
        f"hiddenStopHits={i681['Hidden']} confirmStop={confirm_stop}"
    )
    out_lines.append(
        f"video681 path={_video_path(v_flags, v_ren)} rendered={rendered} rectErr={i681['RectErr']} "
        f"frameAtMs={_fmt_ms(i681['FrameAt'])} "
        f"decAvgMs={_fmt_avg(i681['DecSum'], i681['DecN'])}(n={i681['DecN']},max={v_max_dec}) "
        f"renAvgMs={_fmt_avg(i681['RenSum'], i681['RenN'])}(n={i681['RenN']},max={v_max_ren}) "
        f"frameWaitMaxMs={i681['FrameWait']} pollMaxMs={i681['PollMax']} "
        f"uiGapMaxMs={i681['UiGap']} lagMaxMs={i681['LagMax']} idleMaxMs={i681['IdleMax']}"
    )
    out_lines.append(
        f"touch681 stage={_touch_stage(i681, v_ren, tx_total)} "
        f"phoneEffect=NOT_MEASURED_HUMAN_CONFIRM_REQUIRED "
        f"win(d/m/u)={i681['WinDown']}/{i681['WinMove']}/{i681['WinUp']} "
        f"video(d/m/u/c)={i681['Down']}/{i681['Move']}/{i681['Up']}/{i681['Cancel']} "
        f"outside={i681['Outside']} stale={i681['Stale']} lost={i681['Lost']} "
        f"notReady={i681['NotReady']} full={i681['Full']}"
    )
    out_lines.append(
        f"touchPipe681 readyCnt={i681['ReadyCount']} resets={i681['Resets']} "
        f"enq(d/m/u/c)={i681['EnDown']}/{i681['EnMove']}/{i681['EnUp']}/{i681['EnCancel']} "
        f"merged={i681['Merged']} moveDrop={i681['MoveDrop']} peak={i681['Peak']} "
        f"taken={i681['Taken']} discard={i681['Discard']}(old={i681['OldEpoch']},exp={i681['Expired']},bad={i681['BadSeq']}) "
        f"busy={i681['Busy']} writeErr={i681['WriteErr']} "
        f"tx(d/m/u/c)={i681['TxDown']}/{i681['TxMove']}/{i681['TxUp']}/{i681['TxCancel']} "
        f"outOk={i681['OutputOk']} outErr={i681['OutErr']} heldStop={i681['HeldStop']} "
        f"heldWire={i681['HeldWire']} resetDown={i681['ResetDown']} queueMaxMs={i681['QueueMax']}"
    )
    out_lines.append(
        f"touchTime681 traceFormat={'COMPACT' if is_compact else 'PLAIN'} "
        f"readyAtMs={_fmt_ms(i681['ReadyAt'])} frameAtMs={_fmt_ms(i681['FrameAt'])} "
        f"inputAtMs={_fmt_ms(i681['InputAt'])} writeAtMs={_fmt_ms(i681['WriteAt'])} "
        f"postGotAtMs={_fmt_ms(i681['GotAt'])} postShownAtMs={_fmt_ms(i681['ShownAt'])} "
        f"lastRenderAtMs={_fmt_ms(i681['LastRenderAt'])} closeAtMs={_fmt_ms(i681['CloseAt'])} "
        f"bytes(pre/post)={i681['BeforeBytes']}/{i681['AfterBytes']} "
        f"frames(pre/post)={i681['BeforeFrames']}/{i681['AfterFrames']} "
        f"render(pre/post)={i681['BeforeRender']}/{i681['AfterRender']} "
        f"maxRxGapMs={i681['MaxRxGap']}"
    )
    return "\n".join(out_lines)
