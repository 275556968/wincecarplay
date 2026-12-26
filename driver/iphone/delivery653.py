"""Numeric transport evidence for the first nonempty reply of one 6.53 run."""

PREFIX = "lwN653"
ROWS = tuple(tuple(PREFIX + key for key in row.split()) for row in (
    "GenLen GenMs IsM2 WriteOK WriteErr OutputOK OutputErr Untracked GenWorkMs",
    "Queued Submitted SubmitMs SubmitWorkMs Full FullMs FullBytes UniqueBytes CoverMs Cancel Short Error",
    "AckCalls AckBytes AckMs AckDoneMs RxNext RxOld RxAhead RxOverlap TailSkip",
))
FIELDS = tuple(key for row in ROWS for key in row)


def collect(lines, row):
    values = {}
    for fields in ROWS:
        group = row(fields[0])
        if group.keys() != set(fields):
            return None
        source = next(line for line in lines if line.startswith(fields[0]+"="))
        if len(source.split()) != len(fields):
            return None
        values.update(group)
    return values


def consistent(d):
    v = {key[len(PREFIX):]: d[key] for key in FIELDS}
    rx = ("RxNext", "RxOld", "RxAhead", "RxOverlap")
    if sum(v[k] for k in rx) != d["lwN652PayMatch"]:
        return False
    length = v["GenLen"]
    if not length:
        return not any(n for k, n in v.items() if k not in rx) and not d["lwN649M2Sent"]
    if (not d["lwN652RecvCalls"] or length > 2048
            or v["GenMs"] < d["lwN652FirstRecvMs"]
            or v["IsM2"] and not d["lwN649M2Sent"]
            or any(v[k] > 1 for k in ("IsM2", "WriteOK", "OutputOK", "Untracked"))):
        return False
    # Output is attempted iff the COPY write succeeds. ERR_OK is zero.
    if (v["WriteOK"] + bool(v["WriteErr"]) != 1
            or v["OutputOK"] + bool(v["OutputErr"]) != v["WriteOK"]
            or max(v["WriteErr"], v["OutputErr"]) > 128):
        return False
    queued, sent, full = v["Queued"], v["Submitted"], v["Full"]
    unique, total, ack = v["UniqueBytes"], v["FullBytes"], v["AckBytes"]
    if (not v["WriteOK"] or v["Untracked"]) and (queued or ack or v["TailSkip"]):
        return False
    # A submit failure has no handle; a pending OUT need not have completed.
    if (not full + v["Short"] + v["Cancel"] <= sent <= queued
            or full + v["Short"] + v["Cancel"] + v["Error"] > queued
            or any(v[a] > d[b] for a, b in (
                ("Queued", "lwQueued"), ("Submitted", "lwSubmitted"), ("Full", "lwFull"),
                ("Cancel", "lwCancelled"), ("Short", "lwShortWrite"), ("Error", "lwWriteError")))):
        return False
    if (not full <= total <= full*length or not unique <= min(total, length)
            or bool(full) != bool(unique) or total > full*unique
            or not v["AckCalls"] <= ack <= length or bool(v["AckCalls"]) != bool(ack)):
        return False
    # A USB completion and a TCP ACK are independent observations. Do not
    # manufacture either one from the other. A real event can occur at 0 ms.
    for flag, k, earliest in (
        (length, "GenMs", 0), (length, "GenWorkMs", 0),
        (sent, "SubmitMs", v["GenMs"]), (sent, "SubmitWorkMs", 0),
        (full, "FullMs", v["SubmitMs"]), (unique == length, "CoverMs", v["FullMs"]),
        (ack, "AckMs", v["GenMs"]), (ack == length, "AckDoneMs", v["AckMs"]),
    ):
        if (flag and not earliest <= v[k] <= d["lwMs"]) or (not flag and v[k]):
            return False
    return True


def stage(v):
    """Call only after report validation; use the explicit event gates."""
    length = v["GenLen"]
    if not length:
        return "NO_REPLY"
    if not v["WriteOK"]:
        return "TCP_WRITE_FAILED"
    if v["Untracked"]:
        return "NOT_TRACKABLE"
    if v["AckBytes"] == length:
        return "TCP_ACK_COMPLETE"
    if v["AckBytes"]:
        return "TCP_ACK_PARTIAL"
    if v["UniqueBytes"] == length:
        return "USB_COMPLETE_NO_TCP_ACK"
    if v["UniqueBytes"]:
        return "USB_PARTIAL"
    if v["Submitted"]:
        return "USB_SUBMITTED_NOT_FULL"
    if v["Queued"]:
        return "NCM_QUEUED_NOT_SUBMITTED"
    return "OUTPUT_FAILED" if v["OutputErr"] else "TCP_QUEUED_NO_NCM"


def details(report):
    """Only for 6.53 metadata already accepted by the complete report checker."""
    v = {key[len(PREFIX):]: int(value) for key, value in
         (tok.split("=", 1) for tok in report.split() if tok.startswith(PREFIX) and "=" in tok)
         if key in FIELDS}
    n = v["GenLen"]
    label = "M2" if v["IsM2"] else "other" if n else "none"
    def at(key, present):
        return str(v[key]) if present else "-"
    return "\n".join((
        f"firstReply={label} delivery={stage(v)} generatedBytes={n} untracked={v['Untracked']}",
        f"writeOK={v['WriteOK']} writeErr={v['WriteErr']} outputOK={v['OutputOK']} outputErr={v['OutputErr']}",
        f"ncmQueued={v['Queued']} submitted={v['Submitted']} full={v['Full']} cancel={v['Cancel']} "
        f"short={v['Short']} error={v['Error']} skippedAfterFin={v['TailSkip']}",
        f"usbUniqueBytes={v['UniqueBytes']} usbRepeatedBytes={v['FullBytes']-v['UniqueBytes']} "
        f"ackBytes={v['AckBytes']} ackCallbacks={v['AckCalls']}",
        f"fromPumpMs: gen={at('GenMs', n)} submit={at('SubmitMs', v['Submitted'])} "
        f"full={at('FullMs', v['Full'])} covered={at('CoverMs', n and v['UniqueBytes']==n)} "
        f"firstAck={at('AckMs', v['AckCalls'])} completeAck={at('AckDoneMs', n and v['AckBytes']==n)}",
        f"withinPumpMs: gen={at('GenWorkMs', n)} submit={at('SubmitWorkMs', v['Submitted'])}",
        f"beforeInput: next={v['RxNext']} old={v['RxOld']} ahead={v['RxAhead']} overlap={v['RxOverlap']}",
    ))
