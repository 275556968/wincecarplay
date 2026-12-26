"""6.67 Pair-Setup M4 timing/TLV metadata collector and consistency checks."""

PREFIX = "lwN667"

ROWS = (
    tuple(PREFIX + k for k in (
        "GenMs", "GenLen", "GenBodyLen", "GenCseq", "GenTlvMask", "GenTlvCnt",
        "GenState", "GenProofLen", "GenEncLen", "GenCertLen", "GenSigLen", "GenMfiLen",
    )),
    tuple(PREFIX + k for k in (
        "WriteMs", "WriteLen", "WriteOk", "WriteErr", "OutputMs", "OutputOk",
        "OutputErr", "PreUnacked", "PcbSndBuf", "WriteTracked",
    )),
    tuple(PREFIX + k for k in (
        "SubmitMs", "EmitFirstMs", "EmitCount", "EmitBytes", "UsbFirstMs",
        "UsbDoneMs", "UsbBytes", "UsbFrames", "OutCancel", "OutError", "OutShort",
    )),
    tuple(PREFIX + k for k in ("AckCalls", "AckBytes", "AckFirstMs", "AckDoneMs")),
)
FIELDS = tuple(k for row in ROWS for k in row)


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


def _n(d, name):
    return d.get(PREFIX + name, 0)


def consistent(d):
    gen, glen = _n(d, "GenMs"), _n(d, "GenLen")
    if glen == 0:
        return not any(_n(d, k) for k in FIELDS)
    if not gen or "lwN651M4Len" not in d or d["lwN651M4Len"] != glen:
        return False
    if d.get("lwN656M3Ms") and gen < d["lwN656M3Ms"]:
        return False
    if not d.get("lwN649M4Sent") or d.get("lwN651M4MfiErr", 0) != 0:
        return False
    body, mask, count = _n(d, "GenBodyLen"), _n(d, "GenTlvMask"), _n(d, "GenTlvCnt")
    if not (0 < body < glen and count >= 2 and (mask & 3) == 3):
        return False
    if _n(d, "GenState") != 4 or _n(d, "GenProofLen") != 64:
        return False
    if d.get("lwN651M1Method") == 1:
        if (not (mask & 4) or not _n(d, "GenEncLen") or not d.get("lwN651M4MfiSent")
                or not _n(d, "GenCertLen") or not _n(d, "GenSigLen") or not _n(d, "GenMfiLen")):
            return False
    elif (mask != 3 or count != 2 or any(_n(d, k) for k in
                                         ("GenEncLen", "GenCertLen", "GenSigLen", "GenMfiLen"))):
        return False
    wms, oms = _n(d, "WriteMs"), _n(d, "OutputMs")
    if not wms or wms < gen or _n(d, "WriteLen") != glen:
        return False
    if _n(d, "WriteOk") not in (0, 1) or _n(d, "OutputOk") not in (0, 1):
        return False
    if _n(d, "WriteTracked") not in (0, 1):
        return False
    if _n(d, "WriteOk"):
        if _n(d, "WriteErr"):
            return False
    elif _n(d, "WriteErr") == 0 or oms or _n(d, "OutputOk") or _n(d, "OutputErr"):
        return False
    if oms and oms < wms:
        return False
    if _n(d, "OutputOk") and not oms:
        return False
    if _n(d, "OutputErr") and _n(d, "OutputOk"):
        return False
    if _n(d, "WriteTracked"):
        if not _n(d, "WriteOk") or not oms:
            return False
    else:
        if any(_n(d, k) for k in ("SubmitMs", "EmitFirstMs", "EmitCount", "EmitBytes",
                                  "UsbFirstMs", "UsbDoneMs", "UsbBytes", "UsbFrames",
                                  "OutCancel", "OutError", "OutShort", "AckCalls",
                                  "AckBytes", "AckFirstMs", "AckDoneMs")):
            return False
    ecount, ebytes = _n(d, "EmitCount"), _n(d, "EmitBytes")
    ubytes, uframes = _n(d, "UsbBytes"), _n(d, "UsbFrames")
    if bool(ecount) != bool(_n(d, "EmitFirstMs")) or (ecount == 0) != (ebytes == 0):
        return False
    if ubytes > glen or ubytes > ebytes or ebytes > glen * max(ecount, 1):
        return False
    if uframes and not ubytes or ubytes and not uframes:
        return False
    if bool(_n(d, "UsbDoneMs")) != (ubytes == glen):
        return False
    sms = _n(d, "SubmitMs")
    if sms and (not ecount or sms < oms):
        return False
    if _n(d, "UsbFirstMs") and (not sms or _n(d, "UsbFirstMs") < sms):
        return False
    if _n(d, "UsbDoneMs") and _n(d, "UsbDoneMs") < _n(d, "UsbFirstMs"):
        return False
    abytes, acalls = _n(d, "AckBytes"), _n(d, "AckCalls")
    if abytes > glen or bool(abytes) != bool(acalls) or bool(abytes) != bool(_n(d, "AckFirstMs")):
        return False
    if abytes and _n(d, "AckFirstMs") < wms:
        return False
    if bool(_n(d, "AckDoneMs")) != (abytes == glen):
        return False
    if _n(d, "AckDoneMs") and _n(d, "AckDoneMs") < _n(d, "AckFirstMs"):
        return False
    return True


def details(text):
    d = {}
    for line in text.lstrip("\ufeff").splitlines():
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if v.isascii() and v.isdecimal():
                    d[k] = int(v)
    if not all(k in d for k in FIELDS):
        return "m4trace667=INCOMPLETE"
    boot, start = d.get("lwTBootMs"), d.get("lwTStartAtMs")
    origin = start - boot if boot is not None and start is not None and start >= boot else 0

    def rel(v):
        return "-" if not v else f"{v - origin:+d}"

    g = lambda k: d[PREFIX + k]
    return (
        f"m4trace667 gen={g('GenMs')}ms({rel(g('GenMs'))})/{g('GenLen')}B body={g('GenBodyLen')} "
        f"cseq={g('GenCseq')} tlv=0x{g('GenTlvMask'):x} n={g('GenTlvCnt')} state={g('GenState')} "
        f"proof={g('GenProofLen')} enc={g('GenEncLen')} cert={g('GenCertLen')} sig={g('GenSigLen')} mfi={g('GenMfiLen')} "
        f"write={g('WriteMs')}ms({rel(g('WriteMs'))})/{g('WriteLen')}B ok={g('WriteOk')} err={g('WriteErr')} "
        f"out={g('OutputMs')}ms({rel(g('OutputMs'))}) ok={g('OutputOk')} err={g('OutputErr')} "
        f"preUnacked={g('PreUnacked')} sndBuf={g('PcbSndBuf')} tracked={g('WriteTracked')} "
        f"usb=submit:{rel(g('SubmitMs'))},emitFirst:{rel(g('EmitFirstMs'))},emitN:{g('EmitCount')},emitB:{g('EmitBytes')},"
        f"first:{rel(g('UsbFirstMs'))},done:{rel(g('UsbDoneMs'))},bytes:{g('UsbBytes')}/{g('GenLen')},frames:{g('UsbFrames')},"
        f"cancel:{g('OutCancel')},err:{g('OutError')},short:{g('OutShort')} "
        f"ack=calls:{g('AckCalls')},bytes:{g('AckBytes')}/{g('GenLen')},first:{rel(g('AckFirstMs'))},done:{rel(g('AckDoneMs'))}"
    )
