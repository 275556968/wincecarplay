"""Read-only 6.76 screen ChaCha20-Poly1305 decryption + H.264 NAL header verification checker.
Never certifies rendered pixels; distinguishes decrypted/NAL-verified frames from raw wire candidates.
"""
if __package__:
    from . import report673, report675
else:
    import report673, report675

PREFIX = "CEProbe 6.76 / "
HEADER = PREFIX + "05AC:12A8 / cfg6 NCM 3/4 screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 60s / SD"
VERDICT = "SD676_SCREEN_DECRYPT"
PREFIX677 = "CEProbe 6.77 / "
HEADER677 = PREFIX677 + "05AC:12A8 / cfg6 NCM 3/4 screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD"
VERDICT677 = "SD677_SCREEN_DECRYPT_90S"
PREFIX678 = "CEProbe 6.78 / "
HEADER678 = PREFIX678 + "05AC:12A8 / cfg6 NCM 3/4 cmd-viewarea + screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD"
VERDICT678 = "SD678_CMD_VIEWAREA_90S"
PREFIX679 = "CEProbe 6.79 / "
HEADER679 = PREFIX679 + "05AC:12A8 / cfg6 NCM 3/4 h264-overlay + cmd-viewarea + screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD"
VERDICT679 = "SD679_H264_OVERLAY_90S"
PREFIX680 = "CEProbe 6.80 / "
HEADER680 = PREFIX680 + "05AC:12A8 / cfg6 NCM 3/4 hwvid-recover + ncm-reasm + ntp + cmd-viewarea + screen-decrypt + 120s / SD"
VERDICT680 = "SD680_HWVID_RECOVER_120S"
_N680_ROWS = (tuple(
    "lwN680Flags lwN680ReasmBlocks lwN680SplitWaits lwN680Resyncs lwN680NdpEarly "
    "lwN680CtrlResets lwN680RecoverStarts lwN680PeerTimingPort lwN680NtpReqTx lwN680EvRxReply".split()
),)
_V680_ROWS = tuple(tuple(row.split()) for row in (
    "lwV680Flags lwV680RingOk lwV680Pushed lwV680DropFull lwV680DropBig "
    "lwV680BadNal lwV680HwInit lwV680InitErr lwV680HdrOk lwV680HdrErr",
    "lwV680Width lwV680Height lwV680DecOk lwV680DecErr lwV680RenOk lwV680RenErr "
    "lwV680FbRenOk lwV680NullSurf lwV680DrainCnt lwV680WaitIdr lwV680LastProcErr "
    "lwV680MaxDecMs lwV680MaxRenMs",
))
_C678_ROWS = (tuple(
    "lwC678Flags lwC678CmdModesChanged lwC678CmdRequestViewArea lwC678CmdDisableBt "
    "lwC678CmdRequestUi lwC678CmdOther lwC678CmdParseErr lwC678EvKeyReady "
    "lwC678EvUpdateSent lwC678EvWriteErr".split()
),)
_V679_ROWS = tuple(tuple(row.split()) for row in (
    "lwV679Flags lwV679RingOk lwV679Pushed lwV679DropFull lwV679DropBig "
    "lwV679BadNal lwV679HwInit lwV679InitErr lwV679HdrOk",
    "lwV679Width lwV679Height lwV679DecOk lwV679DecErr lwV679RenOk "
    "lwV679RenErr lwV679WaitIdr lwV679MaxDecMs lwV679MaxRenMs",
))

_D676_ROWS = tuple(tuple(row.split()) for row in (
    "lwD676Flags lwD676KeyReady lwD676ConnIdOk lwD676AvccOk lwD676Profile "
    "lwD676Level lwD676NalLenSize lwD676SpsCount lwD676PpsCount lwD676SpsBytes",
    "lwD676PpsBytes lwD676DecOk lwD676DecFail lwD676TooBig lwD676PlainBytes "
    "lwD676MaxFrameBytes lwD676NalWalkOk lwD676NalWalkErr lwD676IdrFrames lwD676NonIdrFrames",
))

_D676_KEYS = frozenset(name for row in _D676_ROWS for name in row)
_ROWS = report675._ROWS[:-3] + _D676_ROWS + report675._ROWS[-3:]


def _bad_d676(values):
    bad = []
    key_ready = values["lwD676KeyReady"]
    conn_ok = values["lwD676ConnIdOk"]
    avcc_ok = values["lwD676AvccOk"]
    sps_cnt = values["lwD676SpsCount"]
    pps_cnt = values["lwD676PpsCount"]
    dec_ok = values["lwD676DecOk"]
    dec_fail = values["lwD676DecFail"]
    too_big = values["lwD676TooBig"]
    plain_b = values["lwD676PlainBytes"]
    max_fb = values["lwD676MaxFrameBytes"]
    nal_ok = values["lwD676NalWalkOk"]
    nal_err = values["lwD676NalWalkErr"]
    idr = values["lwD676IdrFrames"]
    non_idr = values["lwD676NonIdrFrames"]
    vcand = values["lwS674VideoCandMsgs"]

    if key_ready > 1 or conn_ok > 1 or avcc_ok > 1:
        bad.append("d676-bool-out-of-range")
    if key_ready and not conn_ok:
        bad.append("d676-key-without-connid")
    if dec_ok > 0 and not key_ready:
        bad.append("d676-dec-ok-without-key")
    if dec_fail > 0 and not key_ready:
        bad.append("d676-dec-fail-without-key")
    if avcc_ok and (sps_cnt == 0 or pps_cnt == 0):
        bad.append("d676-avcc-ok-missing-sps-pps")
    if dec_ok + dec_fail + too_big > vcand + values["lwS674EmptyVideoMsgs"]:
        bad.append("d676-frame-counts-exceed-wire")
    if nal_ok + nal_err != dec_ok:
        bad.append("d676-nal-walk-mismatch-dec-ok")
    if idr + non_idr > nal_ok:
        bad.append("d676-idr-nonidr-exceed-nal-ok")
    if max_fb > plain_b:
        bad.append("d676-max-frame-exceeds-plain-bytes")
    if dec_ok == 0 and plain_b > 0:
        bad.append("d676-plain-bytes-without-dec-ok")
    return bad


def _parse_rows(lines, rows, values):
    for row in rows:
        prefix = row[0] + "="
        matched = [l for l in lines if l.startswith(prefix)]
        if len(matched) != 1:
            return False
        parts = matched[0].split()
        if len(parts) != len(row):
            return False
        for token, key in zip(parts, row):
            if not token.startswith(key + "="):
                return False
            raw = token[len(key) + 1:]
            if not raw.isdigit():
                return False
            values[key] = int(raw)
    return True


def summary(lines, lab_fields, details=False):
    if not lines:
        return "MIXED_REPORT"
    is_678 = False
    is_679 = False
    is_680 = False
    if lines[0] == HEADER:
        verdict, bad_code, expect_win = VERDICT, "SD676_INCONSISTENT", 60000
    elif lines[0] == HEADER677:
        verdict, bad_code, expect_win = VERDICT677, "SD677_INCONSISTENT", 90000
    elif lines[0] == HEADER678:
        verdict, bad_code, expect_win, is_678 = VERDICT678, "SD678_INCONSISTENT", 90000, True
    elif lines[0] == HEADER679:
        verdict, bad_code, expect_win, is_678, is_679 = VERDICT679, "SD679_INCONSISTENT", 90000, True, True
    elif lines[0] == HEADER680:
        verdict, bad_code, expect_win, is_678, is_680 = VERDICT680, "SD680_INCONSISTENT", 120000, True, True
    else:
        return "MIXED_REPORT"
    c678_lines = [l for l in lines if l.startswith("lwC678Flags=")]
    if is_678 != bool(c678_lines):
        return "MIXED_REPORT"
    v679_lines = [l for l in lines if any(l.startswith(k + "=") for k in ("lwV679Flags", "lwV679Width"))]
    if is_679 != bool(v679_lines):
        return "MIXED_REPORT"
    n680_lines = [l for l in lines if l.startswith("lwN680Flags=")]
    v680_lines = [l for l in lines if any(l.startswith(k + "=") for k in ("lwV680Flags", "lwV680Width"))]
    if is_680 != bool(n680_lines) or is_680 != bool(v680_lines):
        return "MIXED_REPORT"
    if any(l.lstrip().startswith(("lwI681", "T681=", "A681=", "N681=", "localUsbCount=", "lwN682")) for l in lines):
        return "MIXED_REPORT"
    # Validate all 6.75 invariants on the 6.75 subset first
    d676_lines = [l for l in lines if any(l.startswith(k + "=") for k in ("lwD676Flags", "lwD676PpsBytes"))]
    non_d676 = [l for l in lines if l not in d676_lines and l not in c678_lines and l not in v679_lines and l not in n680_lines and l not in v680_lines]
    base_lines = [report675.HEADER] + non_d676[1:]
    base_out = report675.summary(base_lines, lab_fields, details=True)
    base_verdict = base_out.splitlines()[0]
    if base_verdict != report675.VERDICT:
        return base_out if details else base_verdict

    values = {}
    if not _parse_rows(d676_lines, _D676_ROWS, values):
        return bad_code
    if is_678 and not _parse_rows(c678_lines, _C678_ROWS, values):
        return bad_code
    if is_679 and not _parse_rows(v679_lines, _V679_ROWS, values):
        return bad_code
    if is_680 and (not _parse_rows(n680_lines, _N680_ROWS, values) or not _parse_rows(v680_lines, _V680_ROWS, values)):
        return bad_code
    # Pull cross-checked 674 wire counters and 658 window length
    s674_msg_rows = tuple(r for r in report675._ROWS if "lwS674VideoCandMsgs" in r)
    if not _parse_rows(non_d676, s674_msg_rows, values):
        return bad_code
    win_row = next((l for l in non_d676 if "lwN658WindowMs=" in l), None)
    if win_row is None:
        return bad_code
    win_tok = next((tok for tok in win_row.split() if tok.startswith("lwN658WindowMs=")), None)
    if not win_tok or not win_tok[15:].isdigit():
        return bad_code
    win_ms = int(win_tok[15:])

    bad = _bad_d676(values)
    if win_ms != expect_win:
        bad.append(f"window-ms-mismatch:{win_ms}!={expect_win}")
    if is_678:
        cmd_row = next((l for l in non_d676 if "lwN670CommandSeen=" in l), None)
        if cmd_row is None:
            return bad_code
        cmd_tok = next((tok for tok in cmd_row.split() if tok.startswith("lwN670CommandSeen=")), None)
        if not cmd_tok or not cmd_tok[18:].isdigit():
            return bad_code
        cmd_total = int(cmd_tok[18:])
        cmd_sum = (values["lwC678CmdModesChanged"] + values["lwC678CmdRequestViewArea"] +
                   values["lwC678CmdDisableBt"] + values["lwC678CmdRequestUi"] +
                   values["lwC678CmdOther"] + values["lwC678CmdParseErr"])
        if cmd_sum != cmd_total:
            bad.append(f"c678-cmd-sum-mismatch:{cmd_sum}!={cmd_total}")
        if values["lwC678EvKeyReady"] > 1:
            bad.append("c678-ev-key-out-of-range")
        if values["lwC678EvUpdateSent"] > 0 and not values["lwC678EvKeyReady"]:
            bad.append("c678-update-sent-without-key")
    if is_679:
        if values["lwV679RingOk"] > 1 or values["lwV679HwInit"] > 1 or values["lwV679HdrOk"] > 1:
            bad.append("v679-bool-out-of-range")
        if values["lwV679HdrOk"] and not values["lwV679HwInit"]:
            bad.append("v679-hdr-without-hwinit")
        if values["lwV679RenOk"] > 0 and (not values["lwV679HdrOk"] or values["lwV679DecOk"] == 0):
            bad.append("v679-ren-without-dec")
        if values["lwV679Pushed"] > values["lwD676NalWalkOk"]:
            bad.append("v679-pushed-exceeds-nal-ok")
    if is_680:
        if values["lwV680RingOk"] > 1 or values["lwV680HwInit"] > 1 or values["lwV680HdrOk"] > 1:
            bad.append("v680-bool-out-of-range")
        if values["lwV680HdrOk"] and not values["lwV680HwInit"]:
            bad.append("v680-hdr-without-hwinit")
        if values["lwV680RenOk"] > 0 and (not values["lwV680HdrOk"] or values["lwV680DecOk"] == 0):
            bad.append("v680-ren-without-dec")
        if values["lwV680FbRenOk"] > values["lwV680RenOk"]:
            bad.append("v680-fb-ren-exceeds-ren")
        if values["lwV680Pushed"] > values["lwD676NalWalkOk"]:
            bad.append("v680-pushed-exceeds-nal-ok")
        if values["lwN680RecoverStarts"] > 2:
            bad.append("n680-recover-starts-out-of-range")
        if values["lwN680PeerTimingPort"] > 65535:
            bad.append("n680-timing-port-out-of-range")
    if bad:
        return bad_code + "\n" + " ".join(bad) if details else bad_code

    if not details:
        return verdict

    out_lines = base_out.splitlines()
    out_lines[0] = verdict
    out_lines.append(
        f"decrypt676 keyReady={values['lwD676KeyReady']} connIdOk={values['lwD676ConnIdOk']} "
        f"avccOk={values['lwD676AvccOk']} profile={values['lwD676Profile']} level={values['lwD676Level']} "
        f"nalLen={values['lwD676NalLenSize']} sps={values['lwD676SpsCount']}({values['lwD676SpsBytes']}B) "
        f"pps={values['lwD676PpsCount']}({values['lwD676PpsBytes']}B) "
        f"decOk={values['lwD676DecOk']} decFail={values['lwD676DecFail']} tooBig={values['lwD676TooBig']} "
        f"plainBytes={values['lwD676PlainBytes']} maxFrame={values['lwD676MaxFrameBytes']} "
        f"nalOk={values['lwD676NalWalkOk']} nalErr={values['lwD676NalWalkErr']} "
        f"idr={values['lwD676IdrFrames']} nonIdr={values['lwD676NonIdrFrames']} windowMs={win_ms}"
    )
    if is_678:
        out_lines.append(
            f"cmd678 modesChanged={values['lwC678CmdModesChanged']} "
            f"requestViewArea={values['lwC678CmdRequestViewArea']} "
            f"disableBt={values['lwC678CmdDisableBt']} requestUi={values['lwC678CmdRequestUi']} "
            f"other={values['lwC678CmdOther']} parseErr={values['lwC678CmdParseErr']} "
            f"evKeyReady={values['lwC678EvKeyReady']} evUpdateSent={values['lwC678EvUpdateSent']} "
            f"evWriteErr={values['lwC678EvWriteErr']}"
        )
    if is_679:
        out_lines.append(
            f"vid679 ringOk={values['lwV679RingOk']} pushed={values['lwV679Pushed']} "
            f"dropFull={values['lwV679DropFull']} dropBig={values['lwV679DropBig']} "
            f"badNal={values['lwV679BadNal']} hwInit={values['lwV679HwInit']} "
            f"initErr={values['lwV679InitErr']} hdrOk={values['lwV679HdrOk']} "
            f"size={values['lwV679Width']}x{values['lwV679Height']} "
            f"decOk={values['lwV679DecOk']} decErr={values['lwV679DecErr']} "
            f"renOk={values['lwV679RenOk']} renErr={values['lwV679RenErr']} "
            f"waitIdr={values['lwV679WaitIdr']} maxDecMs={values['lwV679MaxDecMs']} "
            f"maxRenMs={values['lwV679MaxRenMs']}"
        )
    if is_680:
        out_lines.append(
            f"net680 flags={values['lwN680Flags']} reasmBlocks={values['lwN680ReasmBlocks']} "
            f"splitWaits={values['lwN680SplitWaits']} resyncs={values['lwN680Resyncs']} "
            f"ndpEarly={values['lwN680NdpEarly']} ctrlResets={values['lwN680CtrlResets']} "
            f"recoverStarts={values['lwN680RecoverStarts']} peerTimingPort={values['lwN680PeerTimingPort']} "
            f"ntpReqTx={values['lwN680NtpReqTx']} evRxReply={values['lwN680EvRxReply']}"
        )
        out_lines.append(
            f"vid680 ringOk={values['lwV680RingOk']} pushed={values['lwV680Pushed']} "
            f"dropFull={values['lwV680DropFull']} dropBig={values['lwV680DropBig']} "
            f"badNal={values['lwV680BadNal']} hwInit={values['lwV680HwInit']} "
            f"initErr={values['lwV680InitErr']} hdrOk={values['lwV680HdrOk']} "
            f"hdrErr={values['lwV680HdrErr']} size={values['lwV680Width']}x{values['lwV680Height']} "
            f"decOk={values['lwV680DecOk']} decErr={values['lwV680DecErr']} "
            f"renOk={values['lwV680RenOk']} renErr={values['lwV680RenErr']} "
            f"fbRenOk={values['lwV680FbRenOk']} nullSurf={values['lwV680NullSurf']} "
            f"drainCnt={values['lwV680DrainCnt']} waitIdr={values['lwV680WaitIdr']} "
            f"lastProcErr={values['lwV680LastProcErr']} maxDecMs={values['lwV680MaxDecMs']} "
            f"maxRenMs={values['lwV680MaxRenMs']}"
        )
    return "\n".join(out_lines)
